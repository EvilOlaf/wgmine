#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <sched.h>
#include <poll.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/prctl.h>
#include <sys/mman.h>
#include <time.h>
#include <math.h>

#include <sodium.h>

#define BENCHMARK_SECONDS 5 // for each method
#define MAX_ARITHMETICS 3   // field arithmetics that one machine can use

// The fast search needs 128-bit integers and a little-endian host.
#if defined(O64) && defined(__SIZEOF_INT128__) && defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
#define FAST_SEARCH
#define MAX_PREFIX 10 // the fast search compares the first 8 bytes of a public key
#else
#define MAX_PREFIX 43 // a public key has 43 characters before the padding
#endif

// The search of a worker
enum method
{
  METHOD_BEST,    // fast search with the fastest field arithmetic
  METHOD_C,       // fast search with the C field arithmetic
  METHOD_FALLBACK // one random key and one scalar multiplication per try
};

struct job
{
  char const **prefixes;
  size_t prefixes_len;
  double seconds; // benchmark duration, 0 = search
  int method;
  int worker;     // number of this worker
  int out_fd;     // search: "public private\n" lines, benchmark: one struct benchmark_result
  int arithmetic; // field arithmetic of this worker, for the benchmark result
};

struct benchmark_result
{
  double rate; // keys per second
  int arithmetic;
};

// Memory that the main process and the workers share.
static volatile uint64_t *shared_keys;       // keys that each worker tested
static volatile unsigned char *shared_done;  // per prefix: 1 = needs no more key pairs
static volatile uint32_t *shared_generation; // the main process increments it with each change of shared_done

static void shared_init(int cpus, size_t prefixes_len)
{
  size_t keys_size = cpus * sizeof *shared_keys;
  char *memory = mmap(NULL, sizeof *shared_generation + keys_size + prefixes_len + 1, PROT_READ | PROT_WRITE,
                      MAP_SHARED | MAP_ANONYMOUS, -1, 0);

  if (memory == MAP_FAILED)
  {
    perror("mmap");
    exit(2);
  }
  // keys first: they need the largest alignment
  shared_keys = (void *)memory;
  shared_generation = (void *)(memory + keys_size);
  shared_done = (void *)(memory + keys_size + sizeof *shared_generation);
}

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

static void report_rate(const struct job *job, double rate)
{
  struct benchmark_result result = {rate, job->arithmetic};
  write_all(job->out_fd, &result, sizeof result);
}

// Derives the public key with libsodium. Writes the key pair if a prefix matches.
// The main process drops the key pair if that prefix needs no more key pairs.
static bool report(const struct job *job, const unsigned char *secretkey)
{
  unsigned char publickey[crypto_box_PUBLICKEYBYTES];
  char b64publickey[64];
  char b64privatekey[64];
  char line[160];

  crypto_scalarmult_base(publickey, secretkey);
  sodium_bin2base64(b64publickey, sizeof b64publickey, publickey, sizeof publickey, sodium_base64_VARIANT_ORIGINAL);

  for (size_t i = 0; i < job->prefixes_len; i++)
  {
    if (strncmp(job->prefixes[i], b64publickey, strlen(job->prefixes[i])) == 0)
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

// Filters for the prefixes that still need key pairs. A benchmark gets one filter that no key matches.
static size_t job_filters(const struct job *job, struct filter *filters)
{
  size_t len = 0;

  if (job->seconds)
  {
    filters[len++] = (struct filter){0, ~0ULL};
    return len;
  }
  for (size_t i = 0; i < job->prefixes_len; i++)
  {
    if (!shared_done[i])
    {
      filters[len++] = filter_parse(job->prefixes[i]);
    }
  }
  return len;
}

// Arm cores differ: some have a fast 64-bit multiplier, on others NEON is about twice as fast.
// One machine can have both kinds. Each worker then stays on one CPU and selects its field arithmetic.
#if defined(__aarch64__) && !defined(NO_ASM)
#define HAVE_NEON_SEARCH
#define SELECT_PER_CPU
#endif

// search.h holds the fast search. It exists once per field arithmetic.
#include "fe51.h"
#define B(name) fe51_##name
#define S(name) c51_##name
#define SEARCH_STORE_DENOMINATORS 0
#define SEARCH_COPY_TABLES 0
#define SEARCH_C51_START 0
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
#undef SEARCH_COPY_TABLES

#ifdef HAVE_NEON_SEARCH
#define SEARCH_STORE_DENOMINATORS 1
#define SEARCH_COPY_TABLES 1

#include "fe25_neon.h"
#define B(name) fe25n_##name
#define S(name) neon_##name
#include "search.h"
#undef B
#undef S

// The mix is for cores with a fast 64-bit multiplier. There the C search computes a start point faster.
#undef SEARCH_C51_START
#define SEARCH_C51_START 1
#include "fe_mixed.h"
#define B(name) fem_##name
#define S(name) mixed_##name
#include "search.h"
#undef B
#undef S

#undef SEARCH_STORE_DENOMINATORS
#undef SEARCH_COPY_TABLES
#endif
#undef SEARCH_C51_START

struct arithmetic
{
  const char *name;
  void (*tables_init)(void);
  void (*mine_keys)(const struct job *job);
#ifdef SELECT_PER_CPU
  int batch_keys; // keys per batch
  void *(*calibration_new)(void);
  bool (*calibration_batch)(void *state);
#endif
};

#ifdef SELECT_PER_CPU
#define ARITHMETIC(name, S, B) \
  (struct arithmetic){name, S##_tables_init, S##_mine_keys, (2 * HALF_BATCH + 1) * B##_LANES, S##_calibration_new, S##_calibration_batch}
#else
#define ARITHMETIC(name, S, B) (struct arithmetic){name, S##_tables_init, S##_mine_keys}
#endif

// The field arithmetics that this machine can use. arithmetics[0] is C.
static struct arithmetic arithmetics[MAX_ARITHMETICS];
static int arithmetics_len;
static int best_arithmetic; // the fastest one. With SELECT_PER_CPU each worker selects its own.

// Lists the field arithmetics for this machine and builds their tables.
// all: build the tables of each arithmetic, else only the tables that a search needs.
static void fast_search_init(bool all)
{
  arithmetics[arithmetics_len++] = ARITHMETIC("C", c51, fe51);
#ifdef HAVE_ADX_SEARCH
  unsigned eax, ebx, ecx, edx;

  // CPUID leaf 7: BMI2 is EBX bit 8, ADX is EBX bit 19
  if (__get_cpuid_count(7, 0, &eax, &ebx, &ecx, &edx) && (ebx >> 8 & 1) && (ebx >> 19 & 1))
  {
    best_arithmetic = arithmetics_len;
    arithmetics[arithmetics_len++] = ARITHMETIC("x86-64 assembly (mulx, adx)", adx, fe64);
  }
#endif
#ifdef HAVE_NEON_SEARCH
  arithmetics[arithmetics_len++] = ARITHMETIC("NEON", neon, fe25n);
  arithmetics[arithmetics_len++] = ARITHMETIC("C and NEON mixed", mixed, fem);
  all = true; // a worker can select each of them
#endif
  for (int i = 0; i < arithmetics_len; i++)
  {
    if (all || i == best_arithmetic)
    {
      arithmetics[i].tables_init();
    }
  }
}

static void fast_mine_keys(const struct job *job)
{
  struct job own = *job;

  own.arithmetic = job->method == METHOD_C ? 0 : best_arithmetic;
#ifdef SELECT_PER_CPU
  if (job->method == METHOD_BEST)
  {
    // Select the fastest field arithmetic for the CPU of this worker.
    // A round times one batch of each. The fastest of a round wins it, 4 wins select the arithmetic.
    // One measurement of each is not enough: the CPU clock changes during the first milliseconds.
    void *state[MAX_ARITHMETICS];
    int wins[MAX_ARITHMETICS] = {0};

    for (int i = 0; i < arithmetics_len; i++)
    {
      state[i] = arithmetics[i].calibration_new();
    }
    for (int round = 0; wins[own.arithmetic] < 4; round++)
    {
      int fastest = 0;
      double fastest_rate = 0;

      for (int n = 0; n < arithmetics_len; n++)
      {
        int i = (round + n) % arithmetics_len; // another order in each round
        double start = now();
        arithmetics[i].calibration_batch(state[i]);
        double rate = arithmetics[i].batch_keys / (now() - start);
        if (rate > fastest_rate)
        {
          fastest_rate = rate;
          fastest = i;
        }
      }
      if (++wins[fastest] > wins[own.arithmetic])
      {
        own.arithmetic = fastest;
      }
    }
    for (int i = 0; i < arithmetics_len; i++)
    {
      free(state[i]);
    }
  }
#endif
  arithmetics[own.arithmetic].mine_keys(&own);
}
#endif

// Fallback search: one random key and one scalar multiplication per try.
static void fallback_mine_keys(const struct job *job)
{
  unsigned char publickey[crypto_box_PUBLICKEYBYTES];
  unsigned char secretkey[crypto_box_SECRETKEYBYTES];
  char b64publickey[64];
  size_t lengths[job->prefixes_len + 1];
  uint64_t count = 0;
  double start = now();

  for (size_t i = 0; i < job->prefixes_len; i++)
  {
    lengths[i] = strlen(job->prefixes[i]);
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
        report_rate(job, (double)count / elapsed);
        return;
      }
      continue;
    }

    shared_keys[job->worker] = count;
    for (size_t i = 0; i < job->prefixes_len; i++)
    {
      if (!shared_done[i] && strncmp(job->prefixes[i], b64publickey, lengths[i]) == 0)
      {
        report(job, secretkey);
        break;
      }
    }
  }
}

static void mine_keys(const struct job *job)
{
#ifdef FAST_SEARCH
  if (job->method != METHOD_FALLBACK)
  {
    fast_mine_keys(job);
    return;
  }
#endif
  fallback_mine_keys(job);
}

#ifdef SELECT_PER_CPU
// CPUs that this process may use. Worker i runs on worker_cpus[i].
static int worker_cpus[CPU_SETSIZE];
static bool worker_cpus_known;
#endif

static int count_cpus(void)
{
#ifdef SELECT_PER_CPU
  cpu_set_t allowed;
  int cpus = 0;

  if (sched_getaffinity(0, sizeof allowed, &allowed) == 0)
  {
    for (int cpu = 0; cpu < CPU_SETSIZE; cpu++)
    {
      if (CPU_ISSET(cpu, &allowed))
      {
        worker_cpus[cpus++] = cpu;
      }
    }
  }
  worker_cpus_known = cpus > 0;
  if (worker_cpus_known)
  {
    return cpus;
  }
#endif
  return sysconf(_SC_NPROCESSORS_ONLN);
}

// Starts one worker per CPU. Returns the read end of the result pipe.
static int start_workers(struct job job, pid_t pids[], int cpus)
{
  int fds[2];
  pid_t parent = getpid();

  if (pipe(fds))
  {
    perror("pipe");
    exit(2);
  }

  for (int i = 0; i < cpus; i++)
  {
    pids[i] = fork();
    if (pids[i] < 0)
    {
      perror("fork");
      exit(2);
    }
    if (pids[i] == 0)
    {
      // do not outlive the parent
      prctl(PR_SET_PDEATHSIG, SIGKILL);
      if (getppid() != parent)
      {
        _exit(1);
      }
#ifdef SELECT_PER_CPU
      // A worker stays on one CPU: the fastest field arithmetic depends on the core type.
      if (worker_cpus_known)
      {
        cpu_set_t own;
        CPU_ZERO(&own);
        CPU_SET(worker_cpus[i], &own);
        sched_setaffinity(0, sizeof own, &own);
      }
#endif
      close(fds[0]);
      job.out_fd = fds[1];
      job.worker = i;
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

// Text for a number, with a point after each 3 digits: 1.234.567.
// digits > 0 rounds to that number of significant digits.
static const char *format_count(double value, int digits)
{
  static char texts[8][32];
  static int next;
  char plain[32], *text = texts[next++ % 8];
  int len, out = 0;

  if (digits > 0 && value > 0)
  {
    double unit = pow(10, floor(log10(value)) + 1 - digits);
    value = round(value / unit) * unit;
  }
  len = snprintf(plain, sizeof plain, "%.0f", value);
  for (int i = 0; i < len; i++)
  {
    if (i && (len - i) % 3 == 0)
    {
      text[out++] = '.';
    }
    text[out++] = plain[i];
  }
  text[out] = 0;
  return text;
}

// Text for a duration: "0.4 sec", "26 min", "4.3 hrs", "73 days", "13 yrs".
static const char *format_time(double seconds)
{
  static char texts[4][32];
  static int next;
  char *text = texts[next++ % 4];

  if (seconds < 0.1)
    snprintf(text, sizeof texts[0], "<0.1 sec");
  else if (seconds < 10)
    snprintf(text, sizeof texts[0], "%.1f sec", seconds);
  else if (seconds < 90)
    snprintf(text, sizeof texts[0], "%.0f sec", seconds);
  else if (seconds < 90 * 60)
    snprintf(text, sizeof texts[0], "%.0f min", seconds / 60);
  else if (seconds < 48 * 3600)
    snprintf(text, sizeof texts[0], "%.1f hrs", seconds / 3600);
  else if (seconds < 2 * 365.25 * 86400)
    snprintf(text, sizeof texts[0], "%.0f days", seconds / 86400);
  else if (seconds < 100 * 365.25 * 86400)
    snprintf(text, sizeof texts[0], "%.1f yrs", seconds / (365.25 * 86400));
  else
    snprintf(text, sizeof texts[0], "%s yrs", format_count(seconds / (365.25 * 86400), 3));
  return text;
}

// Runs one method on all CPUs. Returns keys per second.
// workers[i] gets the number of workers that used field arithmetic i.
static double benchmark(int cpus, int method, int workers[MAX_ARITHMETICS])
{
  pid_t pids[cpus];
  struct job job = {.seconds = BENCHMARK_SECONDS, .method = method};
  struct benchmark_result result;
  double keys_per_second = 0;

  memset(workers, 0, MAX_ARITHMETICS * sizeof *workers);
  int fd = start_workers(job, pids, cpus);
  while (read(fd, &result, sizeof result) == sizeof result)
  {
    keys_per_second += result.rate;
    workers[result.arithmetic]++;
  }
  close(fd);
  stop_workers(pids, cpus);
  return keys_per_second;
}

static void print_rate(const char *method, double rate)
{
  printf("%-58s %15s keys/s\n", method, format_count(rate, 0));
  fflush(stdout);
}

static int run_benchmark(int cpus)
{
  int workers[MAX_ARITHMETICS];

  shared_init(cpus, 0);
  printf("Benchmark: %d workers, %d seconds for each method.\n", cpus, BENCHMARK_SECONDS);
  fflush(stdout);

  // The fallback method runs before sodium_init(). With that call, libsodium 1.0.18
  // selects an AVX ladder on x86-64. That ladder is slower for the base point.
  print_rate("Fallback method, one scalar multiplication for each key:", benchmark(cpus, METHOD_FALLBACK, workers));

#ifdef FAST_SEARCH
  if (sodium_init() < 0)
  {
    fprintf(stderr, "Cannot initialise libsodium.\n");
    return 2;
  }
  fast_search_init(true);
  print_rate("Fast search, field arithmetic in C:", benchmark(cpus, METHOD_C, workers));
#ifdef SELECT_PER_CPU
  print_rate("Fast search, fastest field arithmetic for each CPU:", benchmark(cpus, METHOD_BEST, workers));
  printf("  Workers:");
  for (int i = 0; i < arithmetics_len; i++)
  {
    printf("%s %d with %s", i ? "," : "", workers[i], arithmetics[i].name);
  }
  printf("\n");
#else
  if (best_arithmetic)
  {
    char method[80];
    snprintf(method, sizeof method, "Fast search, %s:", arithmetics[best_arithmetic].name);
    print_rate(method, benchmark(cpus, METHOD_BEST, workers));
  }
#endif
#endif
  return 0;
}

static void print_help(void)
{
  printf("wgmine - find WireGuard key pairs with a chosen start of the public key\n"
         "\n"
         "Usage:\n"
         "  wgmine [-n COUNT] PREFIX...   search key pairs for each PREFIX\n"
         "  wgmine -b                     benchmark this machine\n"
         "  wgmine -h                     show this help\n"
         "\n"
         "Options:\n"
         "  -n COUNT   key pairs for each PREFIX. The default is 1.\n"
         "             0 = no limit, stop the search with Ctrl-C.\n"
         "\n"
         "A PREFIX has 1 to %d characters from: A-Z a-z 0-9 + /\n"
         "Each additional character makes the search 64 times longer.\n"
         "\n"
         "Each key pair is one line on standard output: PUBLIC_KEY PRIVATE_KEY\n"
         "All other text goes to standard error.\n"
         "\n"
         "Examples:\n"
         "  wgmine 123 asdf            one key pair for 123, one for asdf\n"
         "  wgmine -n 5 NYC+ > keys    five key pairs for NYC+ into the file keys\n",
         MAX_PREFIX);
}

static int usage_error(const char *format, ...)
{
  va_list args;

  fprintf(stderr, "wgmine: ");
  va_start(args, format);
  vfprintf(stderr, format, args);
  va_end(args);
  fprintf(stderr, "\nRun 'wgmine -h' for help.\n");
  return 1;
}

struct prefix
{
  const char *text;
  size_t len;
  long need; // key pairs that this prefix still needs, -1 = no limit
};

static bool status_shown; // a status line is on the terminal

static void status_clear(void)
{
  if (status_shown)
  {
    fprintf(stderr, "\r\033[K");
    status_shown = false;
  }
}

// Searches count key pairs for each prefix, 0 = no limit. Prints the key pairs on standard output.
static int search(int cpus, char const **prefixes, size_t prefixes_len, long count)
{
  pid_t pids[cpus];
  struct prefix state[prefixes_len];
  struct job job = {.prefixes = prefixes, .prefixes_len = prefixes_len, .method = METHOD_BEST};
  bool tty = isatty(STDERR_FILENO);
  double interval = tty ? 1 : 60; // seconds between two status lines
  size_t open = prefixes_len;     // prefixes that need more key pairs
  char buf[8192];
  size_t used = 0;

  for (size_t i = 0; i < prefixes_len; i++)
  {
    state[i] = (struct prefix){prefixes[i], strlen(prefixes[i]), count ? count : -1};
  }

  if (count)
  {
    fprintf(stderr, "Search for %ld key pair%s for each of these prefixes:", count, count == 1 ? "" : "s");
  }
  else
  {
    fprintf(stderr, "Search without limit, stop with Ctrl-C. Prefixes:");
  }
  for (size_t i = 0; i < prefixes_len; i++)
  {
    fprintf(stderr, " %s", prefixes[i]);
  }
  fprintf(stderr, "\nWorkers: %d. ", cpus);
#ifdef FAST_SEARCH
#ifdef SELECT_PER_CPU
  fprintf(stderr, "Field arithmetic: each worker selects the fastest for its CPU.\n");
#else
  fprintf(stderr, "Field arithmetic: %s.\n", arithmetics[best_arithmetic].name);
#endif
#else
  fprintf(stderr, "Fallback method: one scalar multiplication for each key.\n");
#endif
  for (size_t i = 0; i < prefixes_len; i++)
  {
    fprintf(stderr, "%s: %s keys on average for one key pair\n", prefixes[i], format_count(pow(64, state[i].len), 0));
  }

  double start = now();
  int fd = start_workers(job, pids, cpus);
  struct pollfd pfd = {fd, POLLIN, 0};
  // Speed: keys between two points in time. The first point is after the start of the workers.
  double mark_time = 0, next = start + 0.5;
  uint64_t mark_keys = 0;
  int marks = 0;

  while (open)
  {
    double t = now();
    int ready = poll(&pfd, 1, t >= next ? 0 : (int)ceil((next - t) * 1000));

    if (ready > 0)
    {
      ssize_t len = read(fd, buf + used, sizeof buf - used);
      if (len <= 0)
      {
        break; // no worker is left
      }
      used += len;

      // The workers write complete lines. A read can end in the middle of a line.
      char *line = buf, *end;
      while (open && (end = memchr(line, '\n', buf + used - line)))
      {
        // The key pair counts for the longest prefix that needs one.
        int best = -1;
        for (size_t i = 0; i < prefixes_len; i++)
        {
          if (state[i].need && strncmp(state[i].text, line, state[i].len) == 0 && (best < 0 || state[i].len > state[best].len))
          {
            best = i;
          }
        }
        if (best >= 0)
        {
          status_clear();
          fwrite(line, 1, end - line + 1, stdout);
          fflush(stdout);
          if (state[best].need > 0 && --state[best].need == 0)
          {
            // the workers stop the search for this prefix
            shared_done[best] = 1;
            (*shared_generation)++;
            open--;
          }
        }
        line = end + 1;
      }
      used = buf + used - line;
      memmove(buf, line, used);
    }

    t = now();
    if (open && t >= next)
    {
      uint64_t keys = 0;
      for (int i = 0; i < cpus; i++)
      {
        keys += shared_keys[i];
      }
      double speed = marks ? (keys - mark_keys) / (t - mark_time) : 0;

      status_clear();
      if (marks == 1)
      {
        // the estimate, one time
        fprintf(stderr, "Speed: %s keys/s\n", format_count(speed, 3));
        for (size_t i = 0; i < prefixes_len && speed > 0; i++)
        {
          double average = pow(64, state[i].len) / speed;
          if (!state[i].need)
          {
            continue;
          }
          if (3 * average < 0.1)
          {
            fprintf(stderr, "%s: less than 0.1 sec for one key pair.\n", state[i].text);
          }
          else
          {
            // 95 % of the searches end before 3 times the average
            fprintf(stderr, "%s: %s on average for one key pair. 95 %% of the searches need less than %s.\n", state[i].text,
                    format_time(average), format_time(3 * average));
          }
        }
      }
      if (marks >= 2)
      {
        int seconds = (int)(t - start);
        fprintf(stderr, "%s%02d:%02d:%02d, %s keys, %s keys/s", tty ? "" : "Status: ", seconds / 3600, seconds / 60 % 60, seconds % 60,
                format_count(keys, 3), format_count(speed, 3));
        if (prefixes_len > 1)
        {
          fprintf(stderr, ", %zu of %zu prefixes open", open, prefixes_len);
        }
        fprintf(stderr, tty ? "" : "\n");
        fflush(stderr);
        status_shown = tty;
      }
      mark_keys = keys;
      mark_time = t;
      next = marks++ ? t + interval : start + 1.5;
    }
  }
  status_clear();
  stop_workers(pids, cpus);
  return open ? 2 : 0;
}

int main(int argc, char const *argv[])
{
  int cpus = count_cpus();
  char const *prefixes[argc];
  size_t prefixes_len = 0;
  bool help = argc < 2, benchmark_mode = false, count_set = false;
  long count = 1;

  for (int i = 1; i < argc; i++)
  {
    const char *arg = argv[i];
    if (strcmp(arg, "-h") == 0 || strcmp(arg, "--help") == 0)
    {
      help = true;
    }
    else if (strcmp(arg, "-b") == 0)
    {
      benchmark_mode = true;
    }
    else if (strncmp(arg, "-n", 2) == 0)
    {
      const char *value = arg[2] ? arg + 2 : i + 1 < argc ? argv[++i] : "";
      char *end;
      count = strtol(value, &end, 10);
      if (!*value || *end || count < 0)
      {
        return usage_error("-n needs a number: 1 or more, or 0 for no limit.");
      }
      count_set = true;
    }
    else if (strcmp(arg, "-e") == 0)
    {
      return usage_error("The option -e does not exist any more. The search prints its estimate without an option.");
    }
    else if (arg[0] == '-')
    {
      return usage_error("Unknown option '%s'.", arg);
    }
    else
    {
      prefixes[prefixes_len++] = arg;
    }
  }

  if (help)
  {
    print_help();
    return 0;
  }
  if (benchmark_mode)
  {
    if (prefixes_len || count_set)
    {
      return usage_error("The benchmark (-b) takes no prefix and no -n.");
    }
    return run_benchmark(cpus);
  }
  if (!prefixes_len)
  {
    return usage_error("No prefix.");
  }

  for (size_t i = 0; i < prefixes_len; i++)
  {
    size_t len = strlen(prefixes[i]);
    if (len < 1 || len > MAX_PREFIX)
    {
      return usage_error("The prefix '%s' has %zu characters. A prefix has 1 to %d characters.", prefixes[i], len, MAX_PREFIX);
    }
    for (size_t c = 0; c < len; c++)
    {
      char chr = prefixes[i][c];
      if (chr != '+' && (chr < '/' || chr > '9') && (chr < 'A' || chr > 'Z') && (chr < 'a' || chr > 'z'))
      {
        return usage_error("The prefix '%s' has the character '%c'. Use only: A-Z a-z 0-9 + /", prefixes[i], chr);
      }
    }
  }

  shared_init(cpus, prefixes_len);
#ifdef FAST_SEARCH
  if (sodium_init() < 0)
  {
    fprintf(stderr, "Cannot initialise libsodium.\n");
    return 2;
  }
  fast_search_init(false);
#endif
  return search(cpus, prefixes, prefixes_len, count);
}
