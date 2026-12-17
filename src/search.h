/*
 * Incremental search, generic over the field arithmetic.
 * main.c includes this file once per arithmetic, with these macros:
 *   B(name)  type and functions of the field, for example fe51_##name
 *   S(name)  names that this file defines, for example c51_##name
 *   SEARCH_STORE_DENOMINATORS  1: keep the denominators of a batch, 0: compute them twice
 *
 * Start from one random clamped key k with public point C.
 * The keys k + 8j have the public points C + j*8G: one point addition each.
 * Points are affine Montgomery (u, v). C + jQ and C - jQ share the denominator
 * u(jQ) - u(C). One inversion serves all denominators of a batch.
 */

typedef struct
{
  B(t) u, v;
} S(point);

// r = p + q for the slope l of the line through p and q
static void S(point_from_slope)(S(point) *r, const S(point) *p, const B(t) qu, const B(t) l)
{
  B(t) u, v, t;
  B(sq)(u, l);
  B(sub)(u, u, B(A));
  B(sub)(u, u, p->u);
  B(sub)(u, u, qu);
  B(sub)(t, p->u, u);
  B(mul)(v, l, t);
  B(sub)(v, v, p->v);
  B(copy)(r->u, u);
  B(copy)(r->v, v);
}

// p and q must differ in u
static void S(point_add)(S(point) *r, const S(point) *p, const S(point) *q)
{
  B(t) d, t, l;
  B(sub)(d, q->u, p->u);
  B(invert)(d, d);
  B(sub)(t, q->v, p->v);
  B(mul)(l, t, d);
  S(point_from_slope)(r, p, q->u, l);
}

static void S(point_double)(S(point) *r, const S(point) *p)
{
  B(t) n, t, d, l;
  B(sq)(n, p->u);
  B(add)(t, n, n);
  B(add)(n, n, t);
  B(mul)(t, B(A2), p->u);
  B(add)(n, n, t);
  B(add)(n, n, B(ONE)); // 3u^2 + 2Au + 1
  B(add)(d, p->v, p->v);
  B(invert)(d, d);
  B(mul)(l, n, d);
  S(point_from_slope)(r, p, p->u, l);
}

static S(point) S(base);                  // G
static S(point) S(steps)[HALF_BATCH + 2]; // steps[j] = j * 8G
static S(point) S(batch_step);            // (2 * HALF_BATCH + 1) * 8G

static void S(tables_init)(void)
{
  B(copy)(S(base).u, B(BASE_U));
  B(copy)(S(base).v, B(BASE_V));
  S(point_double)(&S(steps)[1], &S(base));
  S(point_double)(&S(steps)[1], &S(steps)[1]);
  S(point_double)(&S(steps)[1], &S(steps)[1]);
  S(point_double)(&S(steps)[2], &S(steps)[1]);
  for (int j = 3; j <= HALF_BATCH + 1; j++)
  {
    S(point_add)(&S(steps)[j], &S(steps)[j - 1], &S(steps)[1]);
  }
  S(point_add)(&S(batch_step), &S(steps)[HALF_BATCH], &S(steps)[HALF_BATCH + 1]);
}

struct S(search)
{
  uint64_t k[4]; // secret key of the center
  S(point) center;
  B(t) prod[HALF_BATCH + 1];
#if SEARCH_STORE_DENOMINATORS
  B(t) d[HALF_BATCH + 1];
#endif
};

// New random start key. Checks the start point against libsodium.
static void S(search_init)(struct S(search) *s)
{
  unsigned char secretkey[crypto_box_SECRETKEYBYTES];
  unsigned char publickey[crypto_box_PUBLICKEYBYTES];
  uint64_t low;

  randombytes_buf(secretkey, sizeof secretkey);
  clamp(secretkey);
  memcpy(s->k, secretkey, sizeof s->k);

  // bit 254 is always set
  s->center = S(base);
  for (int i = 253; i >= 0; i--)
  {
    S(point_double)(&s->center, &s->center);
    if ((s->k[i / 64] >> (i % 64)) & 1)
    {
      S(point_add)(&s->center, &s->center, &S(base));
    }
  }

  crypto_scalarmult_base(publickey, secretkey);
  memcpy(&low, publickey, sizeof low);
  if (low != B(low64)(s->center.u))
  {
    fprintf(stderr, "Internal error: start point differs from libsodium.\n");
    _exit(2);
  }
}

// Tests the keys k + 8j for j = -HALF_BATCH..HALF_BATCH, then moves to the next batch.
// Returns true and sets *hit to j for the first match.
static bool S(search_batch)(struct S(search) *s, const struct filter *filters, size_t filters_len, int *hit)
{
  const S(point) *c = &s->center;
  B(t) base, acc, inv, l, t, w, u, v, d;
  unsigned carry;
  bool found = false;

#define CHECK(low, j) \
  do \
  { \
    if (filters_match(low, filters, filters_len) && !found) \
    { \
      found = true; \
      *hit = (j); \
    } \
  } while (0)

// denominator i belongs to steps[i + 1]
#if SEARCH_STORE_DENOMINATORS
#define DENOMINATOR(i) s->d[i]
#else
#define DENOMINATOR(i) d
#endif

  CHECK(B(low64)(c->u), 0);

  // invert all denominators at once
  B(sub_lazy)(s->prod[0], S(steps)[1].u, c->u);
  for (int i = 1; i < HALF_BATCH; i++)
  {
    B(sub_lazy)(DENOMINATOR(i), S(steps)[i + 1].u, c->u);
    B(mul)(s->prod[i], s->prod[i - 1], DENOMINATOR(i));
  }
  B(sub_lazy)(d, S(batch_step).u, c->u);
  B(mul)(s->prod[HALF_BATCH], s->prod[HALF_BATCH - 1], d);
  B(invert)(acc, s->prod[HALF_BATCH]);

  // center of the next batch
  B(add)(base, c->u, B(A));
  B(mul)(inv, acc, s->prod[HALF_BATCH - 1]);
  B(mul)(acc, acc, d);
  B(sub_lazy)(t, S(batch_step).v, c->v);
  B(mul)(l, t, inv);
  B(sq)(u, l);
  B(add)(w, base, S(batch_step).u);
  B(sub)(u, u, w);
  B(sub)(t, c->u, u);
  B(mul)(v, l, t);
  B(sub)(v, v, c->v);

  for (int j = HALF_BATCH; j >= 1; j--)
  {
    if (j > 1)
    {
      B(mul)(inv, acc, s->prod[j - 2]);
#if !SEARCH_STORE_DENOMINATORS
      B(sub_lazy)(d, S(steps)[j].u, c->u);
#endif
      B(mul)(acc, acc, DENOMINATOR(j - 1));
    }
    else
    {
      B(copy)(inv, acc);
    }
    carry = B(wsum)(w, base, S(steps)[j].u);

    // u(C + jQ) = l^2 - A - u(C) - u(jQ)
    B(sub_lazy)(t, S(steps)[j].v, c->v);
    B(mul)(l, t, inv);
    B(sq)(l, l);
    CHECK(B(diff_low64)(l, w, carry), j);

    // C - jQ: same denominator, v(jQ) negated
    B(add_lazy)(t, S(steps)[j].v, c->v);
    B(mul)(l, t, inv);
    B(sq)(l, l);
    CHECK(B(diff_low64)(l, w, carry), -j);
  }
#undef CHECK
#undef DENOMINATOR

  B(copy)(s->center.u, u);
  B(copy)(s->center.v, v);
  scalar_add(s->k, s->k, 8 * (2 * HALF_BATCH + 1));
  return found;
}

static void S(mine_keys)(const struct job *job)
{
  size_t filters_len = job->filters_len;
  struct filter filters[filters_len + 1];
  struct S(search) *search = malloc(sizeof *search);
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

  S(search_init)(search);
  for (;;)
  {
    uint64_t k[4];
    int hit;

    memcpy(k, search->k, sizeof k);
    bool found = S(search_batch)(search, filters, filters_len, &hit);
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
      S(search_init)(search);
    }
  }
}
