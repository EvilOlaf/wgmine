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
/*
 * Incremental search. Start from one random clamped key k with public point C.
 * The keys k + 8j have the public points C + j*8G: one point addition each.
 * Points are affine Montgomery (u, v). C + jQ and C - jQ share the denominator
 * u(jQ) - u(C). One inversion serves all denominators of a batch.
 */

#define HALF_BATCH 1024 // one batch tests 2 * HALF_BATCH + 1 keys

typedef unsigned __int128 u128;
typedef uint64_t fe[5]; // element of GF(2^255 - 19), 51-bit limbs
typedef struct
{
  fe u, v;
} point;

#define MASK51 0x7ffffffffffffULL

static const fe FE_ONE = {1, 0, 0, 0, 0};
static const fe FE_A = {486662, 0, 0, 0, 0};
static const fe FE_2A = {2 * 486662, 0, 0, 0, 0};
static const point BASE = {{9, 0, 0, 0, 0}, {0x1c5a27eced3d9, 0x7cdaf8c36453d, 0x523453248f535, 0x35a700f6e963b, 0x20ae19a1b8a08}};

static inline void fe_copy(fe h, const fe f)
{
  for (int i = 0; i < 5; i++)
    h[i] = f[i];
}

static inline void fe_add(fe h, const fe f, const fe g)
{
  for (int i = 0; i < 5; i++)
    h[i] = f[i] + g[i];
}

// h = f - g + 2p. Limbs of g must not exceed 2^52 - 38.
static inline void fe_sub2p(fe h, const fe f, const fe g)
{
  h[0] = f[0] + 0xFFFFFFFFFFFDAULL - g[0];
  for (int i = 1; i < 5; i++)
    h[i] = f[i] + 0xFFFFFFFFFFFFEULL - g[i];
}

// h = f - g + 4p. Limbs of g must not exceed 2^53 - 76.
static inline void fe_sub4p(fe h, const fe f, const fe g)
{
  h[0] = f[0] + 0x1FFFFFFFFFFFB4ULL - g[0];
  for (int i = 1; i < 5; i++)
    h[i] = f[i] + 0x1FFFFFFFFFFFFCULL - g[i];
}

// Brings limbs below 2^54 back to 51 bits (plus a small carry in limb 1).
static inline void fe_carry(fe h)
{
  uint64_t c;
  c = h[0] >> 51; h[0] &= MASK51; h[1] += c;
  c = h[1] >> 51; h[1] &= MASK51; h[2] += c;
  c = h[2] >> 51; h[2] &= MASK51; h[3] += c;
  c = h[3] >> 51; h[3] &= MASK51; h[4] += c;
  c = h[4] >> 51; h[4] &= MASK51; h[0] += c * 19;
  c = h[0] >> 51; h[0] &= MASK51; h[1] += c;
}

#define FE_REDUCE(h) \
  do \
  { \
    uint64_t r0, r1, r2, r3, r4, c; \
    r0 = (uint64_t)t0 & MASK51; t1 += (uint64_t)(t0 >> 51); \
    r1 = (uint64_t)t1 & MASK51; t2 += (uint64_t)(t1 >> 51); \
    r2 = (uint64_t)t2 & MASK51; t3 += (uint64_t)(t2 >> 51); \
    r3 = (uint64_t)t3 & MASK51; t4 += (uint64_t)(t3 >> 51); \
    r4 = (uint64_t)t4 & MASK51; c = (uint64_t)(t4 >> 51); \
    r0 += c * 19; c = r0 >> 51; r0 &= MASK51; r1 += c; \
    h[0] = r0; h[1] = r1; h[2] = r2; h[3] = r3; h[4] = r4; \
  } while (0)

// One input may have limbs up to 2^53, the other must be carried.
static inline void fe_mul(fe h, const fe f, const fe g)
{
  uint64_t f0 = f[0], f1 = f[1], f2 = f[2], f3 = f[3], f4 = f[4];
  uint64_t g0 = g[0], g1 = g[1], g2 = g[2], g3 = g[3], g4 = g[4];
  uint64_t g1_19 = g1 * 19, g2_19 = g2 * 19, g3_19 = g3 * 19, g4_19 = g4 * 19;
  u128 t0 = (u128)f0 * g0 + (u128)f1 * g4_19 + (u128)f2 * g3_19 + (u128)f3 * g2_19 + (u128)f4 * g1_19;
  u128 t1 = (u128)f0 * g1 + (u128)f1 * g0 + (u128)f2 * g4_19 + (u128)f3 * g3_19 + (u128)f4 * g2_19;
  u128 t2 = (u128)f0 * g2 + (u128)f1 * g1 + (u128)f2 * g0 + (u128)f3 * g4_19 + (u128)f4 * g3_19;
  u128 t3 = (u128)f0 * g3 + (u128)f1 * g2 + (u128)f2 * g1 + (u128)f3 * g0 + (u128)f4 * g4_19;
  u128 t4 = (u128)f0 * g4 + (u128)f1 * g3 + (u128)f2 * g2 + (u128)f3 * g1 + (u128)f4 * g0;
  FE_REDUCE(h);
}

static inline void fe_sq(fe h, const fe f)
{
  uint64_t f0 = f[0], f1 = f[1], f2 = f[2], f3 = f[3], f4 = f[4];
  uint64_t f0_2 = f0 * 2, f1_2 = f1 * 2, f1_38 = f1 * 38, f2_38 = f2 * 38, f3_38 = f3 * 38, f3_19 = f3 * 19, f4_19 = f4 * 19;
  u128 t0 = (u128)f0 * f0 + (u128)f1_38 * f4 + (u128)f2_38 * f3;
  u128 t1 = (u128)f0_2 * f1 + (u128)f2_38 * f4 + (u128)f3_19 * f3;
  u128 t2 = (u128)f0_2 * f2 + (u128)f1 * f1 + (u128)f3_38 * f4;
  u128 t3 = (u128)f0_2 * f3 + (u128)f1_2 * f2 + (u128)f4_19 * f4;
  u128 t4 = (u128)f0_2 * f4 + (u128)f1_2 * f3 + (u128)f2 * f2;
  FE_REDUCE(h);
}

static void fe_sqn(fe h, const fe f, int n)
{
  fe_sq(h, f);
  while (--n)
    fe_sq(h, h);
}

// out = z^(p - 2)
static void fe_invert(fe out, const fe z)
{
  fe t0, t1, t2, t3;
  fe_sq(t0, z); fe_sqn(t1, t0, 2); fe_mul(t1, z, t1); fe_mul(t0, t0, t1);
  fe_sq(t2, t0); fe_mul(t1, t1, t2);
  fe_sqn(t2, t1, 5); fe_mul(t1, t2, t1);
  fe_sqn(t2, t1, 10); fe_mul(t2, t2, t1);
  fe_sqn(t3, t2, 20); fe_mul(t2, t3, t2);
  fe_sqn(t2, t2, 10); fe_mul(t1, t2, t1);
  fe_sqn(t2, t1, 50); fe_mul(t2, t2, t1);
  fe_sqn(t3, t2, 100); fe_mul(t2, t3, t2);
  fe_sqn(t2, t2, 50); fe_mul(t1, t2, t1);
  fe_sqn(t1, t1, 5); fe_mul(out, t1, t0);
}

// First 8 bytes of the encoded element. Input limbs below 2^54.
static inline uint64_t fe_low64(const fe f)
{
  uint64_t h0 = f[0], h1 = f[1], h2 = f[2], h3 = f[3], h4 = f[4], c, q;
  for (int i = 0; i < 2; i++)
  {
    c = h0 >> 51; h0 &= MASK51; h1 += c;
    c = h1 >> 51; h1 &= MASK51; h2 += c;
    c = h2 >> 51; h2 &= MASK51; h3 += c;
    c = h3 >> 51; h3 &= MASK51; h4 += c;
    c = h4 >> 51; h4 &= MASK51; h0 += c * 19;
  }
  // q = 1 if the value is p or more
  q = (h0 + 19) >> 51;
  q = (h1 + q) >> 51;
  q = (h2 + q) >> 51;
  q = (h3 + q) >> 51;
  q = (h4 + q) >> 51;
  h0 += 19 * q;
  c = h0 >> 51; h0 &= MASK51; h1 += c;
  return h0 | (h1 << 51);
}

// Slow point operations for setup: carried inputs and outputs, one inversion per call.
static void fe_sub_carry(fe h, const fe f, const fe g)
{
  fe_sub4p(h, f, g);
  fe_carry(h);
}

static void fe_add_carry(fe h, const fe f, const fe g)
{
  fe_add(h, f, g);
  fe_carry(h);
}

// r = p + q for the slope l of the line through p and q
static void point_from_slope(point *r, const point *p, const fe qu, const fe l)
{
  fe u, v, t;
  fe_sq(u, l);
  fe_sub_carry(u, u, FE_A);
  fe_sub_carry(u, u, p->u);
  fe_sub_carry(u, u, qu);
  fe_sub_carry(t, p->u, u);
  fe_mul(v, l, t);
  fe_sub_carry(v, v, p->v);
  fe_copy(r->u, u);
  fe_copy(r->v, v);
}

// p and q must differ in u
static void point_add(point *r, const point *p, const point *q)
{
  fe d, t, l;
  fe_sub_carry(d, q->u, p->u);
  fe_invert(d, d);
  fe_sub_carry(t, q->v, p->v);
  fe_mul(l, t, d);
  point_from_slope(r, p, q->u, l);
}

static void point_double(point *r, const point *p)
{
  fe n, t, d, l;
  fe_sq(n, p->u);
  fe_add_carry(t, n, n);
  fe_add_carry(n, n, t);
  fe_mul(t, FE_2A, p->u);
  fe_add_carry(n, n, t);
  fe_add_carry(n, n, FE_ONE); // 3u^2 + 2Au + 1
  fe_add_carry(d, p->v, p->v);
  fe_invert(d, d);
  fe_mul(l, n, d);
  point_from_slope(r, p, p->u, l);
}

static point steps[HALF_BATCH + 2]; // steps[j] = j * 8G
static point batch_step;            // (2 * HALF_BATCH + 1) * 8G

static void fast_search_init(void)
{
  point_double(&steps[1], &BASE);
  point_double(&steps[1], &steps[1]);
  point_double(&steps[1], &steps[1]);
  point_double(&steps[2], &steps[1]);
  for (int j = 3; j <= HALF_BATCH + 1; j++)
  {
    point_add(&steps[j], &steps[j - 1], &steps[1]);
  }
  point_add(&batch_step, &steps[HALF_BATCH], &steps[HALF_BATCH + 1]);
}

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

struct search
{
  uint64_t k[4]; // secret key of the center
  point center;
  fe d[HALF_BATCH + 1], prod[HALF_BATCH + 1];
};

// New random start key. Checks the start point against libsodium.
static void search_init(struct search *s)
{
  unsigned char secretkey[crypto_box_SECRETKEYBYTES];
  unsigned char publickey[crypto_box_PUBLICKEYBYTES];
  uint64_t low;

  randombytes_buf(secretkey, sizeof secretkey);
  clamp(secretkey);
  memcpy(s->k, secretkey, sizeof s->k);

  // bit 254 is always set
  s->center = BASE;
  for (int i = 253; i >= 0; i--)
  {
    point_double(&s->center, &s->center);
    if ((s->k[i / 64] >> (i % 64)) & 1)
    {
      point_add(&s->center, &s->center, &BASE);
    }
  }

  crypto_scalarmult_base(publickey, secretkey);
  memcpy(&low, publickey, sizeof low);
  if (low != fe_low64(s->center.u))
  {
    fprintf(stderr, "Internal error: start point differs from libsodium.\n");
    _exit(2);
  }
}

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

// Tests the keys k + 8j for j = -HALF_BATCH..HALF_BATCH, then moves to the next batch.
// Returns true and sets *hit to j for the first match.
static bool search_batch(struct search *s, const struct filter *filters, size_t filters_len, int *hit)
{
  const point *c = &s->center;
  fe base, acc, inv, l, t, w, u, v;
  bool found = false;

#define CHECK(x, j) \
  do \
  { \
    if (filters_match(fe_low64(x), filters, filters_len) && !found) \
    { \
      found = true; \
      *hit = (j); \
    } \
  } while (0)

  CHECK(c->u, 0);

  // invert all denominators at once
  for (int j = 1; j <= HALF_BATCH; j++)
  {
    fe_sub2p(s->d[j - 1], steps[j].u, c->u);
  }
  fe_sub2p(s->d[HALF_BATCH], batch_step.u, c->u);
  fe_copy(s->prod[0], s->d[0]);
  for (int i = 1; i <= HALF_BATCH; i++)
  {
    fe_mul(s->prod[i], s->prod[i - 1], s->d[i]);
  }
  fe_invert(acc, s->prod[HALF_BATCH]);

  // center of the next batch
  fe_add(base, c->u, FE_A);
  fe_mul(inv, acc, s->prod[HALF_BATCH - 1]);
  fe_mul(acc, acc, s->d[HALF_BATCH]);
  fe_sub2p(t, batch_step.v, c->v);
  fe_mul(l, t, inv);
  fe_sq(u, l);
  fe_add(w, base, batch_step.u);
  fe_sub4p(u, u, w);
  fe_carry(u);
  fe_sub2p(t, c->u, u);
  fe_mul(v, l, t);
  fe_sub2p(v, v, c->v);
  fe_carry(v);

  for (int j = HALF_BATCH; j >= 1; j--)
  {
    if (j > 1)
    {
      fe_mul(inv, acc, s->prod[j - 2]);
      fe_mul(acc, acc, s->d[j - 1]);
    }
    else
    {
      fe_copy(inv, acc);
    }
    fe_add(w, base, steps[j].u);

    // u(C + jQ) = l^2 - A - u(C) - u(jQ)
    fe_sub2p(t, steps[j].v, c->v);
    fe_mul(l, t, inv);
    fe_sq(l, l);
    fe_sub4p(l, l, w);
    CHECK(l, j);

    // C - jQ: same denominator, v(jQ) negated
    fe_add(t, steps[j].v, c->v);
    fe_mul(l, t, inv);
    fe_sq(l, l);
    fe_sub4p(l, l, w);
    CHECK(l, -j);
  }
#undef CHECK

  fe_copy(s->center.u, u);
  fe_copy(s->center.v, v);
  scalar_add(s->k, s->k, 8 * (2 * HALF_BATCH + 1));
  return found;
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

static void mine_keys(const struct job *job)
{
  size_t filters_len = job->filters_len;
  struct filter filters[filters_len + 1];
  struct search *search = malloc(sizeof *search);
  uint64_t count = 0;
  double start = now();

  if (!search)
  {
    _exit(1);
  }

  if (job->seconds)
  {
    // benchmark: same number of filters, no match
    filters_len += !filters_len;
    for (size_t i = 0; i < filters_len; i++)
    {
      filters[i] = (struct filter){0, ~0ULL};
    }
  }
  else
  {
    for (size_t i = 0; i < filters_len; i++)
    {
      filters[i] = filter_parse(job->filters[i]);
    }
  }

  search_init(search);
  for (;;)
  {
    uint64_t k[4];
    int hit;

    memcpy(k, search->k, sizeof k);
    bool found = search_batch(search, filters, filters_len, &hit);
    count += 2 * HALF_BATCH + 1;

    if (job->seconds)
    {
      double elapsed = now() - start;
      if (elapsed >= job->seconds)
      {
        double rate = (double)count / elapsed;
        write_all(job->out_fd, &rate, sizeof rate);
        return;
      }
      continue;
    }

    if (found)
    {
      scalar_add(k, k, 8 * (int64_t)hit);
      if (!report(job, (unsigned char *)k))
      {
        fprintf(stderr, "Internal error: candidate key does not match.\n");
        _exit(2);
      }
      if (job->stop_on_find)
      {
        return;
      }
      // Keys of one start key are related. Use each start key for one result only.
      search_init(search);
    }
  }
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
  fast_search_init();
#endif

  fprintf(stderr, "Multiprocessing: %d\n", cpus);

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
