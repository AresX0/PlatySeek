PlatySeek Windows VM networking

The accompanying libslirp-0.dll is built from upstream libslirp 4.9.3
(commit dd76415fce457e319d665eb8210d05c5731360ba) with the accompanying
loopback.patch applied. The source archive includes the upstream copyright
notices and licenses. The modification adds a per-connection, IPv4-loopback
TCP target for PlatySeek's explicitly configured gateway; it does not enable
general guest networking.

Build with MinGW-w64 GCC 15.2.0, the MSYS2 mingw64 GLib 2.90.1-1 headers and
import library, and the source archive. Generate libslirp-version.h from
src/libslirp-version.h.in using version 4.9.3 and version string
"4.9.3-platyseek", apply loopback.patch, and compile all src/*.c as a DLL
with -O2 -std=gnu99 -DBUILDING_LIBSLIRP, linking libglib-2.0, ws2_32 and
iphlpapi, and using -static-libgcc.

PlatySeek only uses this library with the tested QEMU/libslirp binary hashes.
Other Windows installations fail closed until their combination is verified.
