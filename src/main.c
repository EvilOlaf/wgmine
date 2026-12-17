#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/prctl.h>
#include <time.h>
#include <math.h>

#include <sodium.h>

#define BENCHMARK_SECONDS 1

// The fast search needs 128-bit integers and a little-endian host.
#if defined(O64) && defined(__SIZEOF_INT128__) && defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
#define FAST_SEARCH
#endif

struct job
{
  char const **filters;
  size_t filters_len;
  bool stop_on_find;
  double seconds; // benchmark duration, 0 = search without limit
  int out_fd;     // search: "public private\n" lines, benchmark: keys per second
};

static double now(void)
{
  struct timespec t;
  clock_gettime(CLOCK_MONOTONIC, &t);
  return (double)t.tv_sec + (double)t.tv_nsec / 1000000000;
}

static void write_all(int fd, const void *buf, size_t len)
{
  if (write(fd, buf, len) != (ssize_t)len)
  {
    _exit(1);
  }
}

// Derives the public key with libsodium. Writes the key pair if a prefix matches.
static bool report(const struct job *job, const unsigned char *secretkey)
{
  unsigned char publickey[crypto_box_PUBLICKEYBYTES];
  char b64publickey[64];
  char b64privatekey[64];
  char line[160];

  crypto_scalarmult_base(publickey, secretkey);
  sodium_bin2base64(b64publickey, sizeof b64publickey, publickey, sizeof publickey, sodium_base64_VARIANT_ORIGINAL);

  for (size_t i = 0; i < job->filters_len; i++)
  {
    if (strncmp(job->filters[i], b64publickey, strlen(job->filters[i])) == 0)
    {
      sodium_bin2base64(b64privatekey, sizeof b64privatekey, secretkey, crypto_box_SECRETKEYBYTES, sodium_base64_VARIANT_ORIGINAL);
      int len = snprintf(line, sizeof line, "%s %s\n", b64publickey, b64privatekey);
      write_all(job->out_fd, line, len);
      return true;
    }
  }
  return false;
}

static void clamp(unsigned char *secretkey)
{
  secretkey[0] &= 248;
  secretkey[31] &= 127;
  secretkey[31] |= 64;
}

#ifdef FAST_SEARCH
#define HALF_BATCH 1024 // one batch tests 2 * HALF_BATCH + 1 keys

// r = k + off for a 256-bit little-endian k
static void scalar_add(uint64_t r[4], const uint64_t k[4], int64_t off)
{
  uint64_t a = off < 0 ? -(uint64_t)off : (uint64_t)off;
  for (int i = 0; i < 4; i++)
  {
    uint64_t x = k[i];
    r[i] = off < 0 ? x - a : x + a;
    a = off < 0 ? x < a : r[i] < x;
  }
}

struct filter
{
  uint64_t value, mask;
};

static inline bool filters_match(uint64_t low, const struct filter *filters, size_t filters_len)
{
  for (size_t i = 0; i < filters_len; i++)
  {
    if ((low & filters[i].mask) == filters[i].value)
    {
      return true;
    }
  }
  return false;
}

static uint64_t b64_value(char chr)
{
  if (chr >= 'A' && chr <= 'Z')
    return chr - 'A';
  if (chr >= 'a' && chr <= 'z')
    return chr - 'a' + 26;
  if (chr >= '0' && chr <= '9')
    return chr - '0' + 52;
  return chr == '+' ? 62 : 63;
}

// Prefix as value and mask for the first 8 bytes of the public key. At most 10 characters.
static struct filter filter_parse(const char *src)
{
  size_t len = strlen(src);
  struct filter filter = {0, 0};

  if (len)
  {
    uint64_t value = 0;
    for (size_t i = 0; i < len; i++)
    {
      value = (value << 6) + b64_value(src[i]);
    }
    filter.value = __builtin_bswap64(value << (64 - 6 * len));
    filter.mask = __builtin_bswap64(~0ULL << (64 - 6 * len));
  }
  return filter;
}

// search.h holds the fast search. It exists once per field arithmetic.
#include "fe51.h"
#define B(name) fe51_##name
#define S(name) c51_##name
#define SEARCH_STORE_DENOMINATORS 0
#include "search.h"
#undef B
#undef S
#undef SEARCH_STORE_DENOMINATORS

#if defined(__x86_64__) && !defined(NO_ASM)
#define HAVE_ADX_SEARCH
#include <cpuid.h>
#include "fe64_adx.h"
#define B(name) fe64_##name
#define S(name) adx_##name
#define SEARCH_STORE_DENOMINATORS 1
#include "search.h"
#undef B
#undef S
#undef SEARCH_STORE_DENOMINATORS
#endif

static void (*mine_keys)(const struct job *job);

// Selects the field arithmetic for this CPU and builds its tables. Returns its name.
static const char *fast_search_init(void)
{
#ifdef HAVE_ADX_SEARCH
  unsigned eax, ebx, ecx, edx;

  // CPUID leaf 7: BMI2 is EBX bit 8, ADX is EBX bit 19
  if (__get_cpuid_count(7, 0, &eax, &ebx, &ecx, &edx) && (ebx >> 8 & 1) && (ebx >> 19 & 1))
  {
    adx_tables_init();
    mine_keys = adx_mine_keys;
    return "x86-64 assembly (mulx, adx)";
  }
#endif
  c51_tables_init();
  mine_keys = c51_mine_keys;
  return "C";
}
#else
// Portable search: one random key and one scalar multiplication per try.
static void mine_keys(const struct job *job)
{
  unsigned char publickey[crypto_box_PUBLICKEYBYTES];
  unsigned char secretkey[crypto_box_SECRETKEYBYTES];
  char b64publickey[64];
  size_t filters_len = job->seconds ? 0 : job->filters_len; // the benchmark has no filters
  size_t filters_lengths[filters_len + 1];
  uint64_t count = 0;
  double start = now();

  for (size_t i = 0; i < filters_len; i++)
  {
    filters_lengths[i] = strlen(job->filters[i]);
  }

  for (;;)
  {
    randombytes_buf(secretkey, sizeof secretkey);
    clamp(secretkey);
    crypto_scalarmult_base(publickey, secretkey);
    sodium_bin2base64(b64publickey, sizeof b64publickey, publickey, sizeof publickey, sodium_base64_VARIANT_ORIGINAL);
    count++;

    if (job->seconds)
    {
      double elapsed = count % 64 ? 0 : now() - start;
      if (elapsed >= job->seconds)
      {
        double rate = (double)count / elapsed;
        write_all(job->out_fd, &rate, sizeof rate);
        return;
      }
      continue;
    }

    for (size_t i = 0; i < filters_len; i++)
    {
      if (strncmp(job->filters[i], b64publickey, filters_lengths[i]) == 0)
      {
        report(job, secretkey);
        if (job->stop_on_find)
        {
          return;
        }
        break;
      }
    }
  }
}
#endif

// Starts one worker per CPU. Returns the read end of the result pipe.
static int start_workers(struct job job, pid_t pids[], int cpus)
{
  int fds[2];
  pid_t parent = getpid();

  if (pipe(fds))
  {
    perror("pipe");
    exit(1);
  }

  for (int i = 0; i < cpus; i++)
  {
    pids[i] = fork();
    if (pids[i] < 0)
    {
      perror("fork");
      exit(1);
    }
    if (pids[i] == 0)
    {
      // do not outlive the parent
      prctl(PR_SET_PDEATHSIG, SIGKILL);
      if (getppid() != parent)
      {
        _exit(1);
      }
      close(fds[0]);
      job.out_fd = fds[1];
      mine_keys(&job);
      _exit(0);
    }
  }
  close(fds[1]);
  return fds[0];
}

static void stop_workers(pid_t pids[], int cpus)
{
  for (int i = 0; i < cpus; i++)
  {
    kill(pids[i], SIGKILL);
  }
  for (int i = 0; i < cpus; i++)
  {
    waitpid(pids[i], NULL, 0);
  }
}

float benchmark(int cpus, size_t filters_len)
{
  pid_t pids[cpus];
  struct job job = {NULL, filters_len, false, BENCHMARK_SECONDS, -1};
  double rate, keys_per_second = 0;

  int fd = start_workers(job, pids, cpus);
  while (read(fd, &rate, sizeof rate) == sizeof rate)
  {
    keys_per_second += rate;
  }
  close(fd);
  stop_workers(pids, cpus);

  fprintf(stderr, "Benchmark result: %.0f keys/second\n", keys_per_second);
  return keys_per_second;
}

int main(int argc, char const *argv[])
{
  int cpus = sysconf(_SC_NPROCESSORS_ONLN);
  bool batch_mode_enabled = false;
  bool estimate_enabled = false;
  int first = 1; // index of the first prefix
  pid_t pids[cpus];

  for (; first < argc && argv[first][0] == '-'; first++)
  {
    if (strcmp(argv[first], "-b") == 0)
    {
      batch_mode_enabled = true;
    }
    else if (strcmp(argv[first], "-e") == 0)
    {
      estimate_enabled = true;
    }
    else
    {
      fprintf(stderr, "Unknown option: '%s'.\n", argv[first]);
      return -1;
    }
  }
  size_t filters_len = argc - first;

  if (!batch_mode_enabled && filters_len > 1)
  {
    fprintf(stderr, "Too many prefixes. Did you mean to run batch mode? (use flag -b)\n");
    return -1;
  }

  for (int i = first; i < argc; i++)
  {
    size_t len = strlen(argv[i]);
#ifdef FAST_SEARCH
    if (len > 10)
    {
      fprintf(stderr, "Value too long. The fast search hard limits values to 10 characters. Then again, this would take millennia.\n");
      return -1;
    }
#endif
    if (len > 8)
    {
      fprintf(stderr, "Your values **may** be too log. Good luck.\n");
    }

    for (size_t c = 0; c < len; c++)
    {
      char chr = argv[i][c];
      if (chr != '+' && (chr < '/' || chr > '9') && (chr < 'A' || chr > 'Z') && (chr < 'a' || chr > 'z'))
      {
        fprintf(stderr, "Invalid value: '%s'. Only base64 characters are allowed.\n", argv[i]);
        return -1;
      }
    }
  }

#ifdef FAST_SEARCH
  // The portable search does not call sodium_init(). With that call,
  // libsodium 1.0.18 selects an AVX ladder on x86-64. That ladder is
  // slower for the base point.
  if (sodium_init() < 0)
  {
    fprintf(stderr, "Cannot initialise libsodium.\n");
    return -1;
  }
  const char *arithmetic = fast_search_init();
#endif

  fprintf(stderr, "Multiprocessing: %d\n", cpus);
#ifdef FAST_SEARCH
  fprintf(stderr, "Field arithmetic: %s\n", arithmetic);
#endif

  // The benchmark runs without prefixes, or before the search with -e.
  float kps = 0;
  if (!filters_len || estimate_enabled)
  {
    fprintf(stderr, "Benchmarking...\n");
    kps = benchmark(cpus, filters_len ? filters_len : 1);
  }

  if (!filters_len)
  {
    printf("No argument passed, stopping.\n");
    return 0;
  }

  if (batch_mode_enabled)
  {
    fprintf(stderr, "Running batch mode with %zu prefixes\n", filters_len);
  }

  for (int i = first; estimate_enabled && i < argc; i++)
  {
    float expected_wait_s = (float)pow(64, strlen(argv[i])) / kps;
    float expected_throuhput_s = 1 / expected_wait_s;
    if (batch_mode_enabled)
    {
      fprintf(stderr,
              "Expecting to find a key for '%s' once every %.1f seconds. [%.3f keys per hour]\n",
              argv[i], expected_wait_s, expected_throuhput_s * 60 * 60);
    }
    else
    {
      fprintf(stderr, "Estimated wait time: %.1f seconds.\n", expected_wait_s);
    }
  }

  struct job job = {&argv[first], filters_len, !batch_mode_enabled, 0, -1};
  int fd = start_workers(job, pids, cpus);
  char buf[4096];
  ssize_t len;
  bool found = false;

  // Workers write whole lines. Single mode prints the first line only.
  while ((len = read(fd, buf, sizeof buf)) > 0)
  {
    char *end = memchr(buf, '\n', len);
    if (!batch_mode_enabled && end)
    {
      len = end - buf + 1;
    }
    fwrite(buf, 1, len, stdout);
    fflush(stdout);
    found = true;
    if (!batch_mode_enabled)
    {
      break;
    }
  }
  stop_workers(pids, cpus);
  return found ? 0 : 1;
}
