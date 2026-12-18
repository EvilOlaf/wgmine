// Field arithmetic for GF(2^255 - 19) in C: 5 limbs of 51 bits, 128-bit products.
// A carried element has limbs below 2^51 + 2^13. A lazy element has limbs below 2^53.
// fe51_mul() and fe51_sq() take carried and lazy inputs.

typedef unsigned __int128 fe51_u128;
typedef uint64_t fe51_t[5];

// one element per field type: one search lane
#define fe51_LANES 1
typedef uint64_t fe51_low_t;
#define fe51_low_lane(x, lane) (x)

#define FE51_MASK 0x7ffffffffffffULL

static const fe51_t fe51_ONE = {1, 0, 0, 0, 0};
static const fe51_t fe51_A = {486662, 0, 0, 0, 0};
static const fe51_t fe51_A2 = {2 * 486662, 0, 0, 0, 0};
static const fe51_t fe51_BASE_U = {9, 0, 0, 0, 0};
static const fe51_t fe51_BASE_V = {0x1c5a27eced3d9, 0x7cdaf8c36453d, 0x523453248f535, 0x35a700f6e963b, 0x20ae19a1b8a08};

static inline void fe51_copy(fe51_t h, const fe51_t f)
{
  for (int i = 0; i < 5; i++)
    h[i] = f[i];
}

static inline void fe51_carry(fe51_t h)
{
  uint64_t c;
  c = h[0] >> 51; h[0] &= FE51_MASK; h[1] += c;
  c = h[1] >> 51; h[1] &= FE51_MASK; h[2] += c;
  c = h[2] >> 51; h[2] &= FE51_MASK; h[3] += c;
  c = h[3] >> 51; h[3] &= FE51_MASK; h[4] += c;
  c = h[4] >> 51; h[4] &= FE51_MASK; h[0] += c * 19;
  c = h[0] >> 51; h[0] &= FE51_MASK; h[1] += c;
}

// Lazy sum of two carried elements.
static inline void fe51_add_lazy(fe51_t h, const fe51_t f, const fe51_t g)
{
  for (int i = 0; i < 5; i++)
    h[i] = f[i] + g[i];
}

// Lazy difference of two carried elements: f - g + 2p.
static inline void fe51_sub_lazy(fe51_t h, const fe51_t f, const fe51_t g)
{
  h[0] = f[0] + 0xFFFFFFFFFFFDAULL - g[0];
  for (int i = 1; i < 5; i++)
    h[i] = f[i] + 0xFFFFFFFFFFFFEULL - g[i];
}

// f - g + 4p, not carried. Limbs of g must not exceed 2^53 - 76.
static inline void fe51_sub4p(fe51_t h, const fe51_t f, const fe51_t g)
{
  h[0] = f[0] + 0x1FFFFFFFFFFFB4ULL - g[0];
  for (int i = 1; i < 5; i++)
    h[i] = f[i] + 0x1FFFFFFFFFFFFCULL - g[i];
}

// Carried sum of two carried elements.
static inline void fe51_add(fe51_t h, const fe51_t f, const fe51_t g)
{
  fe51_add_lazy(h, f, g);
  fe51_carry(h);
}

// Carried difference of two carried elements.
static inline void fe51_sub(fe51_t h, const fe51_t f, const fe51_t g)
{
  fe51_sub4p(h, f, g);
  fe51_carry(h);
}

#define FE51_REDUCE(h) \
  do \
  { \
    uint64_t r0, r1, r2, r3, r4, c; \
    r0 = (uint64_t)t0 & FE51_MASK; t1 += (uint64_t)(t0 >> 51); \
    r1 = (uint64_t)t1 & FE51_MASK; t2 += (uint64_t)(t1 >> 51); \
    r2 = (uint64_t)t2 & FE51_MASK; t3 += (uint64_t)(t2 >> 51); \
    r3 = (uint64_t)t3 & FE51_MASK; t4 += (uint64_t)(t3 >> 51); \
    r4 = (uint64_t)t4 & FE51_MASK; c = (uint64_t)(t4 >> 51); \
    r0 += c * 19; c = r0 >> 51; r0 &= FE51_MASK; r1 += c; \
    h[0] = r0; h[1] = r1; h[2] = r2; h[3] = r3; h[4] = r4; \
  } while (0)

// Carried product.
static inline void fe51_mul(fe51_t h, const fe51_t f, const fe51_t g)
{
  uint64_t f0 = f[0], f1 = f[1], f2 = f[2], f3 = f[3], f4 = f[4];
  uint64_t g0 = g[0], g1 = g[1], g2 = g[2], g3 = g[3], g4 = g[4];
  uint64_t g1_19 = g1 * 19, g2_19 = g2 * 19, g3_19 = g3 * 19, g4_19 = g4 * 19;
  fe51_u128 t0 = (fe51_u128)f0 * g0 + (fe51_u128)f1 * g4_19 + (fe51_u128)f2 * g3_19 + (fe51_u128)f3 * g2_19 + (fe51_u128)f4 * g1_19;
  fe51_u128 t1 = (fe51_u128)f0 * g1 + (fe51_u128)f1 * g0 + (fe51_u128)f2 * g4_19 + (fe51_u128)f3 * g3_19 + (fe51_u128)f4 * g2_19;
  fe51_u128 t2 = (fe51_u128)f0 * g2 + (fe51_u128)f1 * g1 + (fe51_u128)f2 * g0 + (fe51_u128)f3 * g4_19 + (fe51_u128)f4 * g3_19;
  fe51_u128 t3 = (fe51_u128)f0 * g3 + (fe51_u128)f1 * g2 + (fe51_u128)f2 * g1 + (fe51_u128)f3 * g0 + (fe51_u128)f4 * g4_19;
  fe51_u128 t4 = (fe51_u128)f0 * g4 + (fe51_u128)f1 * g3 + (fe51_u128)f2 * g2 + (fe51_u128)f3 * g1 + (fe51_u128)f4 * g0;
  FE51_REDUCE(h);
}

// Carried square.
static inline void fe51_sq(fe51_t h, const fe51_t f)
{
  uint64_t f0 = f[0], f1 = f[1], f2 = f[2], f3 = f[3], f4 = f[4];
  uint64_t f0_2 = f0 * 2, f1_2 = f1 * 2, f1_38 = f1 * 38, f2_38 = f2 * 38, f3_38 = f3 * 38, f3_19 = f3 * 19, f4_19 = f4 * 19;
  fe51_u128 t0 = (fe51_u128)f0 * f0 + (fe51_u128)f1_38 * f4 + (fe51_u128)f2_38 * f3;
  fe51_u128 t1 = (fe51_u128)f0_2 * f1 + (fe51_u128)f2_38 * f4 + (fe51_u128)f3_19 * f3;
  fe51_u128 t2 = (fe51_u128)f0_2 * f2 + (fe51_u128)f1 * f1 + (fe51_u128)f3_38 * f4;
  fe51_u128 t3 = (fe51_u128)f0_2 * f3 + (fe51_u128)f1_2 * f2 + (fe51_u128)f4_19 * f4;
  fe51_u128 t4 = (fe51_u128)f0_2 * f4 + (fe51_u128)f1_2 * f3 + (fe51_u128)f2 * f2;
  FE51_REDUCE(h);
}

static void fe51_sqn(fe51_t h, const fe51_t f, int n)
{
  fe51_sq(h, f);
  while (--n)
    fe51_sq(h, h);
}

// out = z^(p - 2)
static void fe51_invert(fe51_t out, const fe51_t z)
{
  fe51_t t0, t1, t2, t3;
  fe51_sq(t0, z); fe51_sqn(t1, t0, 2); fe51_mul(t1, z, t1); fe51_mul(t0, t0, t1);
  fe51_sq(t2, t0); fe51_mul(t1, t1, t2);
  fe51_sqn(t2, t1, 5); fe51_mul(t1, t2, t1);
  fe51_sqn(t2, t1, 10); fe51_mul(t2, t2, t1);
  fe51_sqn(t3, t2, 20); fe51_mul(t2, t3, t2);
  fe51_sqn(t2, t2, 10); fe51_mul(t1, t2, t1);
  fe51_sqn(t2, t1, 50); fe51_mul(t2, t2, t1);
  fe51_sqn(t3, t2, 100); fe51_mul(t2, t3, t2);
  fe51_sqn(t2, t2, 50); fe51_mul(t1, t2, t1);
  fe51_sqn(t1, t1, 5); fe51_mul(out, t1, t0);
}

// First 8 bytes of the encoded element. Input limbs below 2^54.
// One carry pass is enough: the result is wrong only for values in [p, 2^255 + 152).
static inline uint64_t fe51_low64(const fe51_t f)
{
  uint64_t h0 = f[0], h1 = f[1], h2 = f[2], h3 = f[3], h4 = f[4], c;
  c = h0 >> 51; h0 &= FE51_MASK; h1 += c;
  c = h1 >> 51; h2 += c;
  c = h2 >> 51; h3 += c;
  c = h3 >> 51; h4 += c;
  c = h4 >> 51; h0 += c * 19;
  return h0 + (h1 << 51);
}

// w = a + b for fe51_diff_low64(). a and b are carried. The carry is always 0.
static inline unsigned fe51_wsum(fe51_t w, const fe51_t a, const fe51_t b)
{
  fe51_add_lazy(w, a, b);
  return 0;
}

// First 8 bytes of the encoded l - w. l is carried, w comes from fe51_wsum().
static inline uint64_t fe51_diff_low64(const fe51_t l, const fe51_t w, unsigned carry)
{
  fe51_t x;
  (void)carry;
  fe51_sub4p(x, l, w);
  return fe51_low64(x);
}

// Squares l in place. Returns the first 8 bytes of the encoded l^2 - w.
#define fe51_sq_diff_low64(l, w, carry) (fe51_sq(l, l), fe51_diff_low64(l, w, carry))
