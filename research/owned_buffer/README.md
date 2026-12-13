# Owned-buffer correctness experiment

Can a decoder recover every input byte from the bytes the encoder actually
returned? This is a Windows 11, x64, user-mode developer control. It reads
no user data. It has no system-memory hooks or deployment dependencies.

## Two checks

1. `contract_tests.cpp` exercises the codec-independent caller with a copy
   operation and a deliberately expanding representation. It rejects invalid
   sizes, incorrect reported lengths, an omitted final zero and a changed byte.
   Its storage examples include a one-byte win, a tie and an overflow trap.
2. `xpress_smoke.cpp` exercises Microsoft's [Compression API](https://learn.microsoft.com/en-us/windows/win32/api/compressapi/nf-compressapi-createcompressor)
   with `COMPRESS_ALGORITHM_XPRESS` in buffer mode, not `COMPRESS_RAW` or
   `COMPRESS_ALGORITHM_XPRESS_HUFF`. It closes the compressor, copies the
   entire [encoded buffer](https://learn.microsoft.com/en-us/windows/win32/api/compressapi/nf-compressapi-compress),
   and opens a fresh [decompressor](https://learn.microsoft.com/en-us/windows/win32/api/compressapi/nf-compressapi-decompress).
   XPRESS is a comparison control only. Neither its format nor performance
   identifies the algorithm used in the Windows compressed-memory store.

Both checks operate on process-owned vectors. The decoder gets only the
stored representation and an output span with the expected size. The caller
initializes each destination byte to the complement of the original, then
requires the exact length and compares every byte. It also checks that the
input and the frame were not modified. Scratch space is limited to
`2 * n + 4096` bytes as an experiment policy, not a universal codec bound.
A failure is reported, never replaced with a successful copy.

### Reproduce the inputs

These synthetic fixtures are generated locally, in the order below.
The 4 KiB unit is an experiment size, not an assumption about OS pages.
See `fixtures` in `owned_unit.hpp` for the complete SHA-256 values.

| ID | Bytes | Generation |
| --- | ---: | --- |
| zero4k | 4096 | All zero |
| ramp4k | 4096 | Zero-based index modulo 256 |
| noise4k | 4096 | Seed 0x6d2b79f5; for each byte apply unsigned 32-bit xorshift left 13, right 17, left 5, then emit the high byte |
| ramp64k | 65536 | Zero-based index modulo 256 |

### Build and check

From a fresh empty output directory in a reviewed x64 MSVC environment,
set the PowerShell variable `$src` to the absolute directory containing
these sources. Build with a current Windows SDK. Do not run elevated.

```powershell
cl /nologo /std:c++20 /permissive- /EHsc /W4 /WX /O2 /MT /utf-8 "$src\contract_tests.cpp" /Focontract_tests.obj /Fecontract_tests.exe
if ($LASTEXITCODE -ne 0) { throw 'contract build failed' }
.\contract_tests.exe
if ($LASTEXITCODE -ne 0) { throw 'contract failed' }
cl /nologo /std:c++20 /permissive- /EHsc /W4 /WX /O2 /MT /utf-8 "$src\xpress_smoke.cpp" /Foxpress_smoke.obj /Fexpress_smoke.exe /link Cabinet.lib Bcrypt.lib
if ($LASTEXITCODE -ne 0) { throw 'XPRESS build failed' }
.\xpress_smoke.exe
if ($LASTEXITCODE -ne 0) { throw 'XPRESS check failed' }
```

Run each executable without arguments. A passing contract prints
`OWNED_UNIT_CONTRACT_OK`. A passing XPRESS probe prints one
`XPRESS_BUFFER_V1` row per fixture followed by `XPRESS_BUFFER_OK cases=4`.
Require exit zero and empty stderr in both cases. Retain the complete rows,
not just the marker. Check IDs and sizes against the table, validate both
input and restored [SHA-256](https://learn.microsoft.com/en-us/windows/win32/api/bcrypt/nf-bcrypt-bcrypthash)
values against the fixtures, and independently decode each `frame_hex` into
exactly `stored` bytes and verify its SHA-256. Include expanding results.

### Interpretation

Record the [research evidence](../../AGENTS.md) separately, including the
source and tool versions, input and output bytes, hardware, platform, CPU
path, elapsed time and peak resources. Do not publish host logs. The smoke
run retains copies for validation; its peak usage is not storage efficiency.

`stored` includes the full buffer-mode representation. `capacity` reports
the retained vector's capacity in bytes, not allocator or OS consumption.
`has_room` illustrates a strict storage test after charging capacity plus
disjoint descriptor, index and allocation overhead. It does not measure any
of those costs. A memory benefit needs a separate controlled-pressure trial
with net residency, commit, working set, CPU and retrieval latency including
the tail. This smoke run cannot establish a speedup or memory savings.
