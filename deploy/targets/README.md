# Hardware targets

One TOML file per hardware target, in the form the model tool keeps under
`models/targets/` (name, interpreter, memory and image limits). Point
`EQUUS_TARGETS_DIR` at a directory of them.

`chips` is this server's addition: patterns for the chip or the board a
node of the target reports in `sys/info` and `sys/manifest` (`*` matches
any run of characters). Without it, the target's name is the pattern. Keys
the server does not use are ignored, so a file can be copied from the model
repository unchanged and given a `chips` line.
