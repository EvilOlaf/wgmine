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
    <a href="https://hub.docker.com/r/thatsed/wgmine">DockerHub</a>
    ·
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
        <li><a href="#docker">Docker</a></li>
        <li><a href="#binary">Binary</a></li>
      </ul>
    </li>
    <li>
      <a href="#building">Building</a>
      <ul>
        <li><a href="#building-from-source">Building from Source</a></li>
        <li><a href="#building-with-docker">Building with Docker</a></li>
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
libsodium checks every result. The assembly is the verified HACL* code from the Linux kernel.
In batch mode each result comes from a new random start key, so the results are not related.

There's also a poorely written and very slow python script inside the `py` folder if you dare tickling that beast.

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

| CPU                                              | Threads | Original         | Fast search, all cores | Fast search with assembly, all cores |
|--------------------------------------------------|---------|------------------|------------------------|--------------------------------------|
| 4x Intel(R) Xeon(R) Gold 6238                    | 176     | 3.455.000 keys/s |   1.200.000.000 keys/s |                 1.495.000.000 keys/s |
| 2x Intel(R) Xeon(R) CPU E5-2697A v4              | 64      | 1.368.000 keys/s |     416.000.000 keys/s |                   590.000.000 keys/s |
| Intel(R) Core(TM) Ultra 9 285H (virtual machine) | 16      |   620.000 keys/s |     198.000.000 keys/s |                   287.000.000 keys/s |

- Original: one random key and one libsodium scalar multiplication per try.
- Fast search: point additions and batch inversion, field arithmetic in C.
- Fast search with assembly: the same search with mulx/adx field arithmetic. This is the current state on x86-64.

Average times to generate one key with fast search with assembly:

| Prefix Length | 4x Xeon Gold 6238 | 2x Xeon E5-2697A v4 | Core Ultra 9 285H |
|---------------|-------------------|---------------------|-------------------|
| 1-4           |         <1 second |           <1 second |         <1 second |
| 5             |         <1 second |           2 seconds |         4 seconds |
| 6             |        46 seconds |           2 minutes |         4 minutes |
| 7             |        49 minutes |             2 hours |           4 hours |
| 8             |            2 days |            5.5 days |           11 days |
| 9             |        4.5 months |              1 year |           2 years |
| 10            |          24 years |            62 years |         127 years |


To benchmark your machine, run `wgmine` without arguments.

If you want to estimate the time to key generation (in seconds) use this formula: 

> 64<sup>prefix_length</sup> / speed


## Usage

```
wgmine [-b] [-e] <PREFIX> [..PREFIXES]
```

### Docker

You can run it with docker:

```
$ docker run --rm thatsed/wgmine NYC+
``` 

The arguments are the same as described below.


### Binary

Download the static Linux x86-64 binary `wgmine-linux-x86_64` from the [releases page](../../releases).
It needs no libsodium on your system. Make it executable:

```
$ chmod +x wgmine-linux-x86_64
$ mv wgmine-linux-x86_64 wgmine
```

Or [build it yourself](#building).

#### Run benchmark

Run without arguments:

```
$ wgmine
```

#### Generate a single key pair

Run with the prefix you want:

```
$ wgmine NYC+
```

#### Estimate the wait time

Set the `-e` flag (before the prefix). wgmine then runs the benchmark first and prints the estimated wait time:

```
$ wgmine -e NYC+
```

#### Bulk generate key pairs

Set the `-b` flag (before the prefixes) then specify as many prefixes as you want.
The more the marrier!

```
$ wgmine -b NYC+ LA [...] 
```

#### Output to file

Generated key pairs are printed on standard output. You can just redirect it to a file, like this:

```
$ wgmine NYC+ LA LOL > output.txt
```

**Note:** Warnings and info messages will be printed to standard error, so you 
will still see them in terminal but not in the output file.


### Python Alternative

> **WARNING:** this script is bad and could hurt your feelings. Handle with caution. It's also very slow. 

Don't use this script unless you absolutely need to, it really is slow.

```
$ cd py
$ pip install --user -r requirements.txt
$ python3 wgmine.py
```

I think you should also use a virtualenv. Be careful with the cryptography version.
There are many later broken versions, or maybe the one I use is, but still it can stop 
generating good keys for completely trash ones.

Always verify the generated private keys are valid by comparing their public counterpart
with the output of `wg pubkey`.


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
- `-static`: puts libsodium and the C library into the executable, so it runs on any x86-64 Linux,
  with or without libsodium. Leave it out if your system has no static libsodium (`libsodium.a`).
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
wgmine prints the selected field arithmetic at the start. To build without the assembly,
add `-DNO_ASM` (CMake: `-DENABLE_ASM=OFF`):

```
$ gcc -O3 -std=gnu99 -DO64 -DNO_ASM -static src/main.c -o wgmine -lsodium -lm
```


### Building with Docker

To get it from the registry:

```
$ docker pull thatsed/wgmine
```

To build it yourself, clone the repo and then:

```
$ docker build -t wgmine .
```

---

To build the unoptimized version (non 64-bit hardware):

```
$ docker build -t wgmine:no-o64 --build-arg=ENABLE_O64=OFF .
```


## Contributing

Feel free to contribute to the project!

I'm **really** inexperienced with C so the code is what it is unfurtunately, but if you
know of any way to improve the code, or even make it more efficient, and would like to do so
please feel free to open a PR. 


## License

It's [MIT](LICENSE).
