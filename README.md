<br />
<p align="center">
  <img src=".img/logo.png" alt="WireGuard logo with 'like a boss' pixellated sunglasses" width="80" height="80">

  <h3 align="center">wgmine</h3>

  <p align="center">
    Generate Vanity Public Keys for WireGuard
    <br>
    You know what opening a wireguard config and finding out comments have been stripped feels like.<br>
    You feel lost: who is this? Who is this peer?? Who's got 10.100.100.4?!
    <br>
    <a href="#usage"><strong>Try it out »</strong></a>
    <br>
    <br>
    <a href="https://github.com/thatsed/wgmine/issues">Report Bug</a>
    ·
    <a href="https://github.com/thatsed/wgmine/issues">Request Feature</a>
  </p>
</p>

<!-- TABLE OF CONTENTS -->
<details open="open">
  <summary>Table of Contents</summary>
  <ol>
    <li>
      <a href="#about-the-project">About The Project</a>
    </li>
    <li>
      <a href="#faqs">FAQs</a>
      <ul>
        <li><a href="#what-does-vanity-key-mean">What does "Vanity Key" mean?</a></li>
        <li><a href="#does-this-make-the-key-less-secure">Does this make the key less secure?</a></li>
      </ul>
    </li>
    <li>
      <a href="#benchmarks">Benchmarks</a>
    </li>
    <li>
      <a href="#usage">Usage</a>
      <ul>
        <li><a href="#binary">Binary</a></li>
        <li><a href="#search-for-key-pairs">Search for key pairs</a></li>
        <li><a href="#output">Output</a></li>
        <li><a href="#changes-in-version-200">Changes in version 2.0.0</a></li>
      </ul>
    </li>
    <li>
      <a href="#building">Building</a>
      <ul>
        <li><a href="#building-from-source">Building from Source</a></li>
      </ul>
    </li>
    <li><a href="#contributing">Contributing</a></li>
    <li><a href="#license">License</a></li>
  </ol>
</details>



## About The Project

This project lets you generate Wireguard key pairs such that the public key starts
with some prefix you want.

This makes identifying peers in Wireguard configurations much easier, and also
gives the owner of the key style points. 

The project is written in [C](https://knowyourmeme.com/memes/i-am-speed) and uses [libsodium](https://github.com/jedisct1/libsodium) for crypto.

The search starts from one random private key and tests the neighbouring keys.
Each test costs one point addition, and all tests of a batch share one field inversion.
libsodium checks every result. The x86-64 assembly is the verified HACL* code from the Linux kernel.
On arm64 the search can use NEON, alone or together with the 64-bit multiplier.
Each result comes from a new random start key, so the results are not related.

This is basically the same as vanity onion urls for Tor network sites. And that's what has inspired this project. 


## FAQs

### What does "Vanity Key" mean?

You get a public key with a customized short prefix (3-5 base64 characters is a sensible size), such as a number or a location.

For example:

```
# locations
NY+p+6jAY4fx5Zs3UMZw6CpyKoNqe+bpk0DASr4NNGQ=
LA+M0ZzicfLygleHA/G/hFiM/Ax0LH+0T2ANN0rirg0=
RM+aK/ipMDTpTAvFINAIs1DThIa6Paz4NzP/pxv3TH4=
MI+T70PpLZMQ3iXx335J4aZlvoNAECgVmy/DUcE+OxU=

# numbers
01+LdFHVkyhqn5WbSgPel9aH9sUCvfexq7t2fTdI+Rc=
02+08YcL5GB44JSPTZOB0jH2vEgcDfodd8zbDZBY71s=
10+/kYE0rlIeZgAXejrYv+f3+psuhHCtDoNnXW7sYiY=
20+f5BbHHGlHfGf7PsEjdXBIzrTOTppwRRQF66mP2n8=

# names
RMN+6VsbTrnltAOhXSz+uvlSoqc4ZKcpLzbamDfVy2k=
TXT+0Xt+xwahPfvNx8hen4mzrSco00dazvIsYq4PRyE=
XXX+d+RvoLrDoYDx9G97oKnJLBYZ12ahHUnhVUtsewE=
SRV+nkiRDYk6Wy2StgUVVqFjjuaadHfbxg+IFQ/+5EY=
007+hWCFxVcCzXruhvA6JnqqzpDQXPpPAcHKau4Xx0A=
```

You don't need to, but I personally like to add `+` at the end of the prefix to make it easier to see.
That's just a preference tho :)

Since public keys are irreversible (by definition) and they depend fully on their private counterpart, the only solution
to the problem is to bruteforce a ton of key pairs until one with a public key matching the prefix is found.


### Does this make the key less secure?

No.

Having a customized prefix on your public keys won't affect its security because
it doesn't give a potential attacker any extra information.

To crack a public key you need to generate private keys until you find one
matching it. An attacker would be looking for the **same** public key, and the prefix
won't thus make any difference. They won't be able to "filter out" keys from this bruteforce
based on the known prefix because they will already look for the whole key. 

Side note: that would be a different story for private keys. There's no such thing
as a "vanity private key" for obvious reasons, but also doing that would lower its security.
It's also way easier to do: you just do it, you can freely choose private keys, no need to mine them.
But please don't. Just let the RNG gods do that job for ya'.


## Benchmarks

| CPU                                                                              | Threads |         Original | Fast search, all cores | Fast search with assembly or NEON, all cores |
|----------------------------------------------------------------------------------|---------|------------------|------------------------|----------------------------------------------|
| 4x Intel(R) Xeon(R) Gold 6238                                                    | 176     | 3.455.000 keys/s |   1.200.000.000 keys/s |                         1.495.000.000 keys/s |
| 2x Intel(R) Xeon(R) CPU E5-2697A v4                                              | 64      | 1.368.000 keys/s |     416.000.000 keys/s |                           590.000.000 keys/s |
| Intel(R) Core(TM) Ultra 9 285H (virtual machine)                                 | 16      |   620.000 keys/s |     198.000.000 keys/s |                           287.000.000 keys/s |
| CIX P1 (8x Cortex-A720, 4x Cortex-A520)                                          | 12      |   311.000 keys/s |     118.000.000 keys/s |                           170.000.000 keys/s |
| Qualcomm QCS6490 (1x Kryo Prime, 3x Kryo Gold, 4x Kryo Silver), Radxa Dragon Q6A | 8       |                - |                      - |                            73.000.000 keys/s |
| Rockchip RK3588S (4x Cortex-A76, 4x Cortex-A55), NanoPi M6                       | 8       |                - |                      - |                            59.800.000 keys/s |
| Rockchip RK3588S (4x Cortex-A76, 4x Cortex-A55), Orange Pi 5                     | 8       |    88.000 keys/s |      25.900.000 keys/s |                            59.500.000 keys/s |
| Amlogic A311D2 (4x Cortex-A73, 4x Cortex-A53), Khadas VIM4                       | 8       |                - |                      - |                            47.900.000 keys/s |
| Broadcom BCM2712 (4x Cortex-A76), Raspberry Pi 5                                 | 4       |                - |                      - |                            44.700.000 keys/s |

- Original: one random key and one libsodium scalar multiplication per try.
- Fast search: point additions and batch inversion, field arithmetic in C.
- Fast search with assembly or NEON: the same search with the fastest field arithmetic of each CPU.
  On x86-64 that is mulx/adx assembly. On arm64 that is NEON, or C and NEON mixed. This is the current state.
- A `-` shows that there is no measurement.
- Radxa Dragon Q6A: the first runs gave 87.500.000 keys/s. The rate fell to about 73.000.000 keys/s
  during 60 runs in sequence. The table shows the later rate.

Average times to generate one key with the current state:

| Prefix Length | 4x Xeon Gold 6238 | 2x Xeon E5-2697A v4 | Core Ultra 9 285H | CIX P1   | QCS6490   | RK3588S  | A311D2   | BCM2712  |
|---------------|-------------------|---------------------|-------------------|----------|-----------|----------|----------|----------|
| 1-3           |          <0.1 sec |            <0.1 sec |          <0.1 sec | <0.1 sec |  <0.1 sec | <0.1 sec | <0.1 sec | <0.1 sec |
| 4             |          <0.1 sec |            <0.1 sec |          <0.1 sec |  0.1 sec |   0.2 sec |  0.3 sec |  0.4 sec |  0.4 sec |
| 5             |           0.7 sec |               2 sec |             4 sec |    6 sec |    15 sec |   18 sec |   22 sec |   24 sec |
| 6             |            46 sec |               2 min |             4 min |    7 min |    16 min |   19 min |   24 min |   26 min |
| 7             |            49 min |               2 hrs |             4 hrs |    7 hrs |  16.5 hrs | 20.5 hrs | 25.5 hrs | 27.5 hrs |
| 8             |            2 days |            5.5 days |           11 days |  19 days | 44.5 days |  55 days |  68 days |  73 days |
| 9             |          139 days |                1 yr |             2 yrs |  3.5 yrs |     8 yrs |  9.5 yrs |   12 yrs |   13 yrs |
| 10            |            24 yrs |              62 yrs |           127 yrs |  215 yrs |   500 yrs |  614 yrs |  763 yrs |  817 yrs |


To benchmark your machine, run `wgmine -b`. The benchmark measures three methods, 5 seconds each:

```
$ wgmine -b
Benchmark: 16 workers, 5 seconds for each method.
Fallback method, one scalar multiplication for each key:           780.812 keys/s
Fast search, field arithmetic in C:                            220.888.648 keys/s
Fast search, x86-64 assembly (mulx, adx):                      286.228.792 keys/s
```

The three lines are the three columns of the table. The fallback method is the method of the original code.

The average time to find one key pair is, in seconds:

> 64<sup>prefix_length</sup> / speed

A search prints this estimate for its prefixes after the first second.


## Usage

```
wgmine [-n COUNT] PREFIX...   search key pairs for each PREFIX
wgmine -b                     benchmark this machine
wgmine -h                     show the help
```

`wgmine` without arguments shows the help.

### Binary

Download the static Linux binary for your CPU from the [releases page](../../releases):
`wgmine-linux-x86_64` for x86-64, `wgmine-linux-aarch64` for arm64.
It needs no libsodium on your system. Make it executable:

```
$ chmod +x wgmine-linux-x86_64
$ mv wgmine-linux-x86_64 wgmine
```

Or [build it yourself](#building).

### Search for key pairs

Give one prefix or more. wgmine finds one key pair for each prefix, then it stops:

```
$ wgmine NYC+ LA
```

A prefix has 1 to 10 characters from `A-Z a-z 0-9 + /`.
Each additional character makes the search 64 times longer.

For more key pairs for each prefix, set `-n`:

```
$ wgmine -n 5 NYC+
```

`-n 0` sets no limit. The search then continues until you stop it with Ctrl-C.

### Output

Each key pair is one line on standard output: the public key, a space, the private key.
You can redirect the key pairs to a file:

```
$ wgmine NYC+ LA LOL > output.txt
```

All other text goes to standard error, so you see it in the terminal and not in the file:

```
$ wgmine Wg45+ > output.txt
Search for 1 key pair for each of these prefixes: Wg45+
Workers: 16. Field arithmetic: x86-64 assembly (mulx, adx).
Wg45+: 1.073.741.824 keys on average for one key pair
Speed: 284.000.000 keys/s
Wg45+: 3.8 sec on average for one key pair. 95 % of the searches need less than 11 sec.
00:00:03, 999.000.000 keys, 287.000.000 keys/s
```

- The first lines show the search and the average number of keys for each prefix.
- After the first second, wgmine prints its speed and the estimated time. The time is an average: a search can end much earlier or later.
- Then a status line shows the elapsed time, the tested keys and the speed.
  It changes each second in a terminal. In a file it comes one time each minute.

### Changes in version 2.0.0

These changes can break scripts for version 1:

- `wgmine` without arguments shows the help. Before, it started the benchmark.
- `-b` starts the benchmark. Before, `-b` started the batch mode. The search of the batch mode is now `-n 0`.
- More than one prefix needs no option. wgmine finds one key pair for each prefix and stops.
- `-e` does not exist any more. A search prints its estimate without an option.
- Wrong arguments give the exit status 1. Before, the exit status was 255.


## Building


### Building from Source

Install build dependencies:
- `gcc`
- `libsodium`

On Ubuntu/Debian:

```
$ sudo apt install libsodium-dev gcc
```

Clone this repo and cd into it:

```
$ git clone https://github.com/thatsed/wgmine.git
$ cd wgmine
```

Build the project:

```
$ gcc -O3 -std=gnu99 -DO64 -static src/main.c -o wgmine -lsodium -lm
```

The release binaries are built with this command. The flags:
- `-O3`: full optimization.
- `-std=gnu99`: C99 with GNU extensions. The x86-64 assembly uses the `asm` keyword, which `-std=c99` rejects.
- `-DO64`: selects the fast search, see below.
- `-static`: puts libsodium and the C library into the executable, so it runs on any Linux of the same
  CPU architecture, with or without libsodium. Leave it out if your system has no static libsodium (`libsodium.a`).
- `-lsodium -lm`: libsodium, and the math library for `pow()`. They must come after `src/main.c`,
  or the linker reports undefined references.

The built (standalone) executable is ``wgmine``. You can install it system-wide by copying it into
any directory in your ``PATH``, such as (usually) `/usr/local/bin`.

CMake builds with the same compiler flags (it needs `cmake` and `make`). It links libsodium dynamically,
unless you add `-DCMAKE_EXE_LINKER_FLAGS=-static`:

```
$ cmake src
$ make
```

---

If the program crashes and/or you are planning to run it on old/32bit hardware, 
consider turning off the 64-bit optimization: leave out `-DO64` (CMake: `-DENABLE_O64=OFF`).

```
$ gcc -O3 -std=gnu99 -static src/main.c -o wgmine -lsodium -lm
```

This option selects the fast search. The fast search needs a 64-bit little-endian
system and GCC or Clang, and limits prefixes to 10 characters.
Without it, wgmine does one full scalar multiplication per key.
That is several hundred times slower, but should then run on anything.

On x86-64 the fast search uses assembly (mulx, adx) if the CPU has BMI2 and ADX, and C on other CPUs.
A search prints the selected field arithmetic at the start.

On arm64 the fast search has three field arithmetics: C with the 64-bit multiplier, NEON, and a mix of both.
Which one is the fastest depends on the core type. A Cortex-A55, A76 or A520 is about twice as fast with NEON as with C.
A Cortex-A720 is about 45 % faster with the mix. Each worker stays on one CPU, measures all three at the start
and uses the fastest one. The benchmark prints the number of workers per field arithmetic.
Build with GCC on arm64: the speed of the NEON code and of the mix depends on the order of the instructions,
and that order was tuned with GCC. GCC 13 to 16 give about the same speed.

To build with the C field arithmetic only, add `-DNO_ASM` (CMake: `-DENABLE_ASM=OFF`):

```
$ gcc -O3 -std=gnu99 -DO64 -DNO_ASM -static src/main.c -o wgmine -lsodium -lm
```


## Contributing

Feel free to contribute to the project!

I'm **really** inexperienced with C so the code is what it is unfurtunately, but if you
know of any way to improve the code, or even make it more efficient, and would like to do so
please feel free to open a PR. 


## License

It's [MIT](LICENSE).
