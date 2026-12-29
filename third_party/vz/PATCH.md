# Patched copy of Code-Hex/vz

`github.com/Code-Hex/vz/v3` v3.8.0 (MIT, see `LICENSE`), without its tests,
examples and tools, and with two changes, in `vz.patch`.

vz and Wails v3 each define an Objective-C class named `AppDelegate`, so a
program with both does not link. The patch renames the one in vz. It belongs
to vz's own demo window, which this app never opens.

vz closed the descriptor of every vsock connection although the framework
owns it and closes it as well. The second close could hit an unrelated
connection or file that had taken the number, and a lock or a quit could then
wait on it for good. The patch copies the descriptor first. vz fixed this in
v4 only (Code-Hex/vz#268).

`check.sh` proves the copy is v3.8.0 plus the patch, against a fresh
download whose hash it pins. It runs on every pull request (`vulncheck.yml`)
and in `make app`, which the release uses. To update vz, copy the new version,
apply the patch and change the version and hash in `check.sh`. Drop the copy,
and the `replace` line in `go.mod`, once either project renames its class and
the app uses a vz with the descriptor fix.
