//! SenML (RFC 8428): self-describing sensor measurements. A pack is an
//! array of records; each says what it measures (its name), in what (its
//! unit), when, and the value, with base fields carrying what records
//! share. JSON (`application/senml+json`) and CBOR (`application/senml+cbor`,
//! integer labels) are both read.
//!
//! Resolution follows §4.6: name = bn + n, time = bt + t (a resolved time
//! under 2^28 is relative to now), value = bv + v, sum = bs + s, unit = u,
//! else bu. A record carries exactly one of v, vs, vb, vd or s. A field this
//! reader does not know whose label ends in `_` must be understood, so the
//! pack is refused, as is a `bver` newer than 10.

use serde::de::{Deserialize, Deserializer, IgnoredAny, SeqAccess, Visitor};
use serde_json::Value;
use std::collections::BTreeMap;
use std::marker::PhantomData;
use std::time::{SystemTime, UNIX_EPOCH};

pub const MAX_RECORDS: usize = 1000;
/// The largest pack /api/senml takes: room for MAX_RECORDS ordinary
/// records, and a bound on what decoding one costs.
pub const MAX_BODY: usize = 256 * 1024;
/// Nesting a CBOR pack may have: the array, a record's map and its values (the
/// decoder's own default allows 256).
const CBOR_DEPTH: usize = 8;
const SUPPORTED_VERSION: i64 = 10;
const RELATIVE_LIMIT: f64 = 268_435_456.0; // 2^28 s

/// One resolved measurement.
#[derive(Debug, Clone, PartialEq)]
pub struct Reading {
    /// The resolved name, bn + n (`urn:dev:sensor-7:temperature`).
    pub name: String,
    /// The record's own part of the name, n (else the last segment of bn):
    /// what is measured (`temperature`).
    pub quantity: String,
    pub unit: Option<String>,
    pub value: Measured,
    /// Unix time in nanoseconds.
    pub time_ns: u128,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Measured {
    Number(f64),
    /// A sum (s): a counter.
    Sum(f64),
    /// String, boolean or data values: kept for completeness, not exported.
    Other,
}

#[derive(Debug, PartialEq)]
pub struct Error(pub String);

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SenML: {}", self.0)
    }
}

fn err<T>(m: impl Into<String>) -> Result<T, Error> {
    Err(Error(m.into()))
}

/// A record's fields under their JSON labels (CBOR's integer labels are
/// translated to these).
type Fields = BTreeMap<String, Value>;

const CBOR_LABELS: [(i64, &str); 15] = [
    (-1, "bver"),
    (-2, "bn"),
    (-3, "bt"),
    (-4, "bu"),
    (-5, "bv"),
    (-6, "bs"),
    (0, "n"),
    (1, "u"),
    (2, "v"),
    (3, "vs"),
    (4, "vb"),
    (5, "s"),
    (6, "t"),
    (7, "ut"),
    (8, "vd"),
];

fn too_many(n: usize) -> Result<(), Error> {
    if n > MAX_RECORDS {
        return err(format!("{n} records: at most {MAX_RECORDS} per pack"));
    }
    Ok(())
}

/// A pack as decoded: its records, or how many there were when there are too many.
enum Pack<R> {
    Records(Vec<R>),
    TooMany(usize),
}

/// Decodes a pack record by record (RFC 8428's array of records): at most
/// MAX_RECORDS are kept, and the records past them are only counted, never built.
impl<'de, R: Deserialize<'de>> Deserialize<'de> for Pack<R> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Records<R>(PhantomData<R>);

        impl<'de, R: Deserialize<'de>> Visitor<'de> for Records<R> {
            type Value = Pack<R>;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("an array of records")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Pack<R>, A::Error> {
                let mut kept = Vec::new();
                while kept.len() < MAX_RECORDS {
                    match seq.next_element()? {
                        Some(r) => kept.push(r),
                        None => return Ok(Pack::Records(kept)),
                    }
                }
                let mut n = kept.len();
                while seq.next_element::<IgnoredAny>()?.is_some() {
                    n += 1;
                }
                Ok(if n > MAX_RECORDS { Pack::TooMany(n) } else { Pack::Records(kept) })
            }
        }

        d.deserialize_seq(Records(PhantomData))
    }
}

fn records<R>(pack: Pack<R>) -> Result<Vec<R>, Error> {
    match pack {
        Pack::Records(r) => Ok(r),
        Pack::TooMany(n) => too_many(n).map(|()| Vec::new()),
    }
}

pub fn parse_json(body: &[u8]) -> Result<Vec<Fields>, Error> {
    if body.len() > MAX_BODY {
        return err(format!("a pack is at most {MAX_BODY} bytes"));
    }
    let mut de = serde_json::Deserializer::from_slice(body);
    let pack = Pack::<Value>::deserialize(&mut de).and_then(|p| de.end().map(|()| p)).map_err(|e| match e.classify() {
        serde_json::error::Category::Data => Error("a pack is a JSON array of records".into()),
        _ => Error(format!("not JSON: {e}")),
    })?;
    records(pack)?
        .into_iter()
        .map(|r| match r {
            Value::Object(o) => Ok(o.into_iter().collect()),
            _ => err("a record is a JSON object"),
        })
        .collect()
}

pub fn parse_cbor(body: &[u8]) -> Result<Vec<Fields>, Error> {
    use base64::Engine;
    if body.len() > MAX_BODY {
        return err(format!("a pack is at most {MAX_BODY} bytes"));
    }
    use ciborium::value::Value as C;
    let pack: Pack<C> = ciborium::de::from_reader_with_recursion_limit(body, CBOR_DEPTH).map_err(|e| match e {
        ciborium::de::Error::Semantic(_, m) if m.starts_with("invalid type") => Error("a pack is a CBOR array of records".into()),
        e => Error(format!("not CBOR: {e}")),
    })?;
    let records = records(pack)?;
    let mut out = Vec::with_capacity(records.len());
    for r in records {
        let C::Map(pairs) = r else { return err("a record is a CBOR map") };
        let mut f = Fields::new();
        for (k, v) in pairs {
            let label = match &k {
                C::Integer(i) => {
                    let i: i64 = (*i).try_into().map_err(|_| Error("CBOR label out of range".into()))?;
                    match CBOR_LABELS.iter().find(|(n, _)| *n == i) {
                        Some((_, l)) => l.to_string(),
                        // Negative labels below -255 are must-understand (RFC 8428 §6).
                        None if i < -255 => return err(format!("must-understand CBOR label {i}")),
                        None => continue,
                    }
                }
                C::Text(t) => t.clone(),
                _ => return err("CBOR label is neither an integer nor text"),
            };
            let jv = match v {
                C::Integer(i) => {
                    let n: i128 = i.into();
                    serde_json::Number::from_f64(n as f64).map(Value::Number).unwrap_or(Value::Null)
                }
                C::Float(x) => serde_json::Number::from_f64(x).map(Value::Number).unwrap_or(Value::Null),
                C::Text(t) => Value::String(t),
                C::Bool(b) => Value::Bool(b),
                // vd is a byte string in CBOR, base64url in JSON.
                C::Bytes(b) => Value::String(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)),
                C::Null => Value::Null,
                _ => return err(format!("unsupported CBOR value for {label}")),
            };
            f.insert(label, jv);
        }
        out.push(f);
    }
    Ok(out)
}

const KNOWN: [&str; 15] = ["bver", "bn", "bt", "bu", "bv", "bs", "n", "u", "v", "vs", "vb", "s", "t", "ut", "vd"];

fn num(f: &Fields, k: &str) -> Result<Option<f64>, Error> {
    match f.get(k) {
        None => Ok(None),
        Some(Value::Number(n)) => {
            n.as_f64().filter(|x| x.is_finite()).map(Some).ok_or_else(|| Error(format!("{k} is not a finite number")))
        }
        Some(_) => err(format!("{k} is not a number")),
    }
}

/// Two finite numbers can still add up past f64::MAX.
fn finite(x: f64, what: &str) -> Result<f64, Error> {
    if x.is_finite() {
        Ok(x)
    } else {
        err(format!("{what} is not a finite number"))
    }
}

fn text<'a>(f: &'a Fields, k: &str) -> Result<Option<&'a str>, Error> {
    match f.get(k) {
        None => Ok(None),
        Some(Value::String(s)) => Ok(Some(s)),
        Some(_) => err(format!("{k} is not a string")),
    }
}

/// RFC 8428 §4.5.1: names start with a letter or digit, then letters,
/// digits and `-:./_`.
fn valid_name(n: &str) -> bool {
    let b = n.as_bytes();
    !b.is_empty() && b.len() <= 256 && b[0].is_ascii_alphanumeric() && b.iter().all(|&c| c.is_ascii_alphanumeric() || b"-:./_".contains(&c))
}

fn valid_unit(u: &str) -> bool {
    !u.is_empty() && u.len() <= 32 && u.bytes().all(|c| c.is_ascii_alphanumeric() || b"%/._-".contains(&c))
}

fn now() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0)
}

/// The measurement a name is of: the record's own n, else the last segment
/// of the base name.
fn quantity_of(n: Option<&str>, bn: &str) -> String {
    match n.filter(|n| !n.is_empty()) {
        Some(n) => n.to_string(),
        None => bn.trim_end_matches([':', '/', '.', '_', '-']).rsplit([':', '/', '.']).next().unwrap_or("").to_string(),
    }
}

/// The base fields in force: each record may replace them for itself and
/// the records after it.
#[derive(Default)]
struct Base {
    n: String,
    t: f64,
    u: Option<String>,
    v: f64,
    s: f64,
}

/// Checks a record's header (must-understand fields, version) and folds its
/// base fields into `base`.
fn read_base(f: &Fields, base: &mut Base) -> Result<(), Error> {
    if let Some(k) = f.keys().find(|k| k.ends_with('_') && !KNOWN.contains(&k.as_str())) {
        return err(format!("must-understand field {k:?}"));
    }
    if let Some(v) = num(f, "bver")? {
        if v > SUPPORTED_VERSION as f64 {
            return err(format!("bver {v} is newer than {SUPPORTED_VERSION}"));
        }
    }
    if let Some(n) = text(f, "bn")? {
        base.n = n.to_string();
    }
    if let Some(t) = num(f, "bt")? {
        base.t = t;
    }
    if let Some(u) = text(f, "bu")? {
        base.u = Some(u.to_string());
    }
    if let Some(v) = num(f, "bv")? {
        base.v = v;
    }
    if let Some(s) = num(f, "bs")? {
        base.s = s;
    }
    Ok(())
}

/// The value a record carries, with the base value or sum added.
fn measured(f: &Fields, base: &Base) -> Result<Measured, Error> {
    if let Some(v) = num(f, "v")? {
        Ok(Measured::Number(finite(base.v + v, "bv + v")?))
    } else if let Some(s) = num(f, "s")? {
        Ok(Measured::Sum(finite(base.s + s, "bs + s")?))
    } else {
        Ok(Measured::Other)
    }
}

/// The record's time in seconds since the epoch; relative times count from `now`.
fn time_of(f: &Fields, base: &Base, now: f64) -> Result<f64, Error> {
    let mut t = base.t + num(f, "t")?.unwrap_or(0.0);
    if t < RELATIVE_LIMIT {
        t += now;
    }
    if !(0.0..1e11).contains(&t) {
        return err(format!("time {t} is out of range"));
    }
    Ok(t)
}

/// The record's unit, else the base unit; checked.
fn unit_of(f: &Fields, base: &Base) -> Result<Option<String>, Error> {
    let unit = match text(f, "u")? {
        Some(u) => Some(u.to_string()),
        None => base.u.clone(),
    };
    match &unit {
        Some(u) if !valid_unit(u) => err(format!("unit {u:?} is not a SenML unit")),
        _ => Ok(unit),
    }
}

/// Turns one record into a reading; a record of base fields only gives none.
fn reading(f: &Fields, base: &Base, now: f64) -> Result<Option<Reading>, Error> {
    let kinds = ["v", "vs", "vb", "vd", "s"].iter().filter(|k| f.contains_key(**k)).count();
    if kinds == 0 {
        if f.keys().all(|k| k.starts_with('b')) {
            return Ok(None);
        }
        return err("no value (v, vs, vb, vd or s)");
    }
    if kinds > 1 {
        return err("more than one value");
    }
    let n = text(f, "n")?;
    let name = format!("{}{}", base.n, n.unwrap_or(""));
    if !valid_name(&name) {
        return err(format!("name {name:?} is not a SenML name"));
    }
    let unit = unit_of(f, base)?;
    let t = time_of(f, base, now)?;
    let value = measured(f, base)?;
    Ok(Some(Reading { quantity: quantity_of(n, &base.n), name, unit, value, time_ns: (t * 1e9) as u128 }))
}

/// Resolves a pack into readings.
pub fn resolve(records: Vec<Fields>) -> Result<Vec<Reading>, Error> {
    too_many(records.len())?;
    let mut base = Base::default();
    let now = now();
    let mut out = Vec::with_capacity(records.len());
    for (i, f) in records.iter().enumerate() {
        let at = |m: String| Error(format!("record {i}: {m}"));
        read_base(f, &mut base).map_err(|e| at(e.0))?;
        if let Some(r) = reading(f, &base, now).map_err(|e| at(e.0))? {
            out.push(r);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn json(s: &str) -> Result<Vec<Reading>, Error> {
        resolve(parse_json(s.as_bytes())?)
    }

    #[test]
    fn rfc8428_multiple_datapoints_example_resolves() {
        // RFC 8428 §5.1.2, abridged.
        let r = json(
            r#"[{"bn":"urn:dev:ow:10e2073a01080063:","bt":1.320067464e+09,"bu":"%RH","v":20},
                {"u":"lon","v":24.30621},{"u":"lat","v":60.07965},
                {"t":60,"v":20.3},{"u":"lon","t":60,"v":24.30622},
                {"u":"lat","t":60,"v":60.07965},{"t":120,"v":20.7}]"#,
        )
        .unwrap();
        assert_eq!(r.len(), 7);
        assert_eq!(r[0].name, "urn:dev:ow:10e2073a01080063:");
        assert_eq!(r[0].unit.as_deref(), Some("%RH"));
        assert_eq!(r[0].value, Measured::Number(20.0));
        assert_eq!(r[0].time_ns, 1_320_067_464_000_000_000);
        assert_eq!(r[1].unit.as_deref(), Some("lon"));
        assert_eq!(r[3].time_ns, 1_320_067_524_000_000_000);
        assert_eq!(r[6].unit.as_deref(), Some("%RH"), "bu applies again");
    }

    #[test]
    fn an_environment_sensor_describes_itself() {
        let r = json(
            r#"[{"bn":"urn:dev:sensor-7:","n":"temperature","u":"Cel","v":21.5},
                {"n":"humidity","u":"%RH","v":41.2},
                {"n":"co2","u":"ppm","v":612},
                {"n":"pressure","u":"Pa","v":101325}]"#,
        )
        .unwrap();
        let q: Vec<_> = r.iter().map(|x| (x.quantity.as_str(), x.unit.as_deref().unwrap())).collect();
        assert_eq!(q, [("temperature", "Cel"), ("humidity", "%RH"), ("co2", "ppm"), ("pressure", "Pa")]);
        assert_eq!(r[0].name, "urn:dev:sensor-7:temperature");
        // No time: now.
        let now_ns = (now() * 1e9) as u128;
        assert!(r[0].time_ns.abs_diff(now_ns) < 5_000_000_000);
    }

    #[test]
    fn base_values_sums_and_relative_times() {
        let r = json(r#"[{"bn":"m:","bv":100,"bs":1000,"n":"a","v":5},{"n":"e","s":2},{"n":"r","v":1,"t":-30}]"#).unwrap();
        assert_eq!(r[0].value, Measured::Number(105.0));
        assert_eq!(r[1].value, Measured::Sum(1002.0));
        let now_ns = (now() * 1e9) as u128;
        assert!((now_ns - r[2].time_ns).abs_diff(30_000_000_000) < 5_000_000_000, "30 s ago");
        assert_eq!(r[1].quantity, "e");
        assert_eq!(json(r#"[{"bn":"urn:dev:s1:temp","v":1}]"#).unwrap()[0].quantity, "temp", "from the base name");
    }

    #[test]
    fn other_values_are_kept_but_not_numbers() {
        let r = json(r#"[{"n":"door","vb":true},{"n":"label","vs":"lab"},{"n":"blob","vd":"AAE"}]"#).unwrap();
        assert!(r.iter().all(|x| x.value == Measured::Other));
    }

    #[test]
    fn what_cannot_be_understood_is_refused() {
        for (pack, why) in [
            (r#"{"n":"a","v":1}"#, "array"),
            (r#"[{"n":"a"}]"#, "no value"),
            (r#"[{"n":"a","v":1,"vs":"x"}]"#, "more than one"),
            (r#"[{"n":"a","v":"1"}]"#, "not a number"),
            (r#"[{"n":"a b","v":1}]"#, "not a SenML name"),
            (r#"[{"n":"-a","v":1}]"#, "not a SenML name"),
            (r#"[{"n":"a","u":"C el","v":1}]"#, "unit"),
            (r#"[{"n":"a","v":1,"foo_":1}]"#, "must-understand"),
            (r#"[{"bver":11,"n":"a","v":1}]"#, "newer"),
            (r#"[{"n":"a","v":1,"t":1e12}]"#, "out of range"),
        ] {
            let e = json(pack).unwrap_err();
            assert!(e.0.contains(why), "{pack}: {e}");
        }
        assert!(json(r#"[{"n":"a","v":1,"comment":"ignored"}]"#).is_ok(), "an unknown field without _ is ignored");
        let many = format!("[{}]", vec![r#"{"n":"a","v":1}"#; MAX_RECORDS + 1].join(","));
        assert!(parse_json(many.as_bytes()).unwrap_err().0.contains("at most"), "refused at decoding");
        let big = format!("[{}]", vec![r#"{}"#; MAX_BODY / 2].join(","));
        assert!(parse_json(big.as_bytes()).unwrap_err().0.contains("bytes"));
    }

    #[test]
    fn a_base_value_and_value_that_overflow_are_refused() {
        // Found by fuzzing: each is finite, their sum is infinite.
        assert_eq!(json(r#"[{"bv":1e308,"n":"a","v":1e308}]"#), Err(Error("record 0: bv + v is not a finite number".into())));
        assert_eq!(json(r#"[{"bs":-1e308,"n":"a","s":-1e308}]"#), Err(Error("record 0: bs + s is not a finite number".into())));
        assert!(json(r#"[{"bv":1e308,"n":"a","v":-1e308}]"#).is_ok());
    }

    #[test]
    fn cbor_with_integer_labels_reads_as_json_does() {
        use ciborium::value::Value as C;
        let pack = C::Array(vec![
            C::Map(vec![
                (C::Integer((-2).into()), C::Text("urn:dev:sensor-7:".into())),
                (C::Integer(0.into()), C::Text("temperature".into())),
                (C::Integer(1.into()), C::Text("Cel".into())),
                (C::Integer(2.into()), C::Float(21.5)),
            ]),
            C::Map(vec![
                (C::Integer(0.into()), C::Text("co2".into())),
                (C::Integer(1.into()), C::Text("ppm".into())),
                (C::Integer(2.into()), C::Integer(612.into())),
            ]),
            C::Map(vec![(C::Integer(0.into()), C::Text("raw".into())), (C::Integer(8.into()), C::Bytes(vec![0, 1]))]),
        ]);
        let mut buf = Vec::new();
        ciborium::ser::into_writer(&pack, &mut buf).unwrap();
        let r = resolve(parse_cbor(&buf).unwrap()).unwrap();
        assert_eq!(r[0].name, "urn:dev:sensor-7:temperature");
        assert_eq!(r[0].value, Measured::Number(21.5));
        assert_eq!(r[1].value, Measured::Number(612.0));
        assert_eq!(r[1].name, "urn:dev:sensor-7:co2", "bn carries over");
        assert_eq!(r[2].value, Measured::Other);

        // A tiny body claiming an enormous array (or map) fails as truncated,
        // without allocating for the claim.
        for claim in [[0x9b_u8, 0, 0, 1, 0, 0, 0, 0, 0], [0xbb_u8, 0, 0, 1, 0, 0, 0, 0, 0]] {
            assert!(parse_cbor(&claim).is_err());
        }
        let mut deep = vec![0x81_u8; 10_000];
        deep.push(0x00);
        assert!(parse_cbor(&deep).is_err(), "nesting is bounded");

        let mut must = Vec::new();
        let bad =
            C::Array(vec![C::Map(vec![(C::Integer((-300).into()), C::Integer(1.into())), (C::Integer(2.into()), C::Integer(1.into()))])]);
        ciborium::ser::into_writer(&bad, &mut must).unwrap();
        assert!(parse_cbor(&must).unwrap_err().0.contains("must-understand"));
    }

    #[test]
    fn a_pack_is_counted_record_by_record() {
        let record = r#"{"n":"a","v":1}"#;
        let full = format!("[{}]", vec![record; MAX_RECORDS].join(","));
        assert_eq!(parse_json(full.as_bytes()).unwrap().len(), MAX_RECORDS, "exactly the limit is a pack");
        let over = format!("[{}]", vec![record; MAX_RECORDS + 2].join(","));
        assert_eq!(parse_json(over.as_bytes()), Err(Error(format!("{} records: at most {MAX_RECORDS} per pack", MAX_RECORDS + 2))));
        // The records past the limit are only skipped, so their syntax still counts.
        assert!(parse_json(format!("{}, {{", &over[..over.len() - 1]).as_bytes()).unwrap_err().0.starts_with("not JSON"));
        assert_eq!(parse_json(br#"[{"n":"a","v":1}] []"#).unwrap_err().0.split(':').next(), Some("not JSON"), "one pack per body");
        for not_a_pack in [&br#"{"n":"a","v":1}"#[..], b"7", b"\"x\"", b"null"] {
            assert_eq!(parse_json(not_a_pack), Err(Error("a pack is a JSON array of records".into())));
        }
        assert_eq!(parse_json(b"[7]"), Err(Error("a record is a JSON object".into())));
    }

    #[test]
    fn a_cbor_pack_is_counted_and_shallow() {
        use ciborium::value::Value as C;
        let record = C::Map(vec![(C::Integer(0.into()), C::Text("a".into())), (C::Integer(2.into()), C::Integer(1.into()))]);
        let encode = |v: &C| {
            let mut buf = Vec::new();
            ciborium::ser::into_writer(v, &mut buf).unwrap();
            buf
        };
        let full = encode(&C::Array(vec![record.clone(); MAX_RECORDS]));
        assert_eq!(parse_cbor(&full).unwrap().len(), MAX_RECORDS);
        let over = encode(&C::Array(vec![record.clone(); MAX_RECORDS + 1]));
        assert_eq!(parse_cbor(&over), Err(Error(format!("{} records: at most {MAX_RECORDS} per pack", MAX_RECORDS + 1))));
        assert_eq!(parse_cbor(&encode(&record)), Err(Error("a pack is a CBOR array of records".into())));
        // A record value nested past CBOR_DEPTH is refused by the decoder itself.
        let mut nested = C::Integer(1.into());
        for _ in 0..CBOR_DEPTH {
            nested = C::Array(vec![nested]);
        }
        let deep = encode(&C::Array(vec![C::Map(vec![(C::Integer(0.into()), nested)])]));
        assert!(parse_cbor(&deep).unwrap_err().0.starts_with("not CBOR"));
    }
}
