// Field arithmetic for GF(2^255 - 19) with NEON: two elements side by side. Include fe51.h first.
// An element has 10 limbs of 26 and 25 bits in turn. Limb i of both elements is one vector.
// The 32-bit NEON multiplier is faster than the 64-bit multiplier on many Arm cores.
// A carried element has even limbs below 2^26 and odd limbs below 2^25 + 2^18.
// A lazy element is the sum of two carried elements, or their difference plus 2p.
// fe25n_mul() and fe25n_sq() take carried and lazy inputs.

#include <arm_neon.h>

// Always inline: the search then computes the multiples of a shared factor once.
#define FE25N_HOT static inline __attribute__((always_inline))

#define fe25n_LANES 2
typedef uint32_t fe25n_t[20]; // limb i of element e is word 2 * i + e
typedef uint64x2_t fe25n_low_t;
#define fe25n_low_lane(x, lane) ((x)[lane])

#define FE25N_BOTH(x) x, x
#define FE25N_MASK26 0x3ffffff
#define FE25N_MASK25 0x1ffffff

static const fe25n_t fe25n_ONE = {FE25N_BOTH(1)};
static const fe25n_t fe25n_A = {FE25N_BOTH(486662)};
static const fe25n_t fe25n_A2 = {FE25N_BOTH(2 * 486662)};

// limbs of 2p and 4p
static const fe25n_t fe25n_P2 = {FE25N_BOTH(0x7ffffda), FE25N_BOTH(0x3fffffe), FE25N_BOTH(0x7fffffe), FE25N_BOTH(0x3fffffe), FE25N_BOTH(0x7fffffe),
                                 FE25N_BOTH(0x3fffffe), FE25N_BOTH(0x7fffffe), FE25N_BOTH(0x3fffffe), FE25N_BOTH(0x7fffffe), FE25N_BOTH(0x3fffffe)};
static const fe25n_t fe25n_P4 = {FE25N_BOTH(0xfffffb4), FE25N_BOTH(0x7fffffc), FE25N_BOTH(0xffffffc), FE25N_BOTH(0x7fffffc), FE25N_BOTH(0xffffffc),
                                 FE25N_BOTH(0x7fffffc), FE25N_BOTH(0xffffffc), FE25N_BOTH(0x7fffffc), FE25N_BOTH(0xffffffc), FE25N_BOTH(0x7fffffc)};

#define FE25N_LOAD(f, mem) \
  uint32x2_t f[10]; \
  for (int i = 0; i < 10; i++) \
    f[i] = vld1_u32(mem + 2 * i)

static inline void fe25n_copy(fe25n_t h, const fe25n_t f)
{
  for (int i = 0; i < 20; i++)
    h[i] = f[i];
}

// Both elements get the value of f (fe51.h). A limb of 51 bits is a limb of 26 bits and a limb of 25 bits.
static inline void fe25n_from_fe51(fe25n_t h, const fe51_t f)
{
  for (int i = 0; i < 5; i++)
  {
    h[4 * i] = h[4 * i + 1] = f[i] & FE25N_MASK26;
    h[4 * i + 2] = h[4 * i + 3] = f[i] >> 26;
  }
}

// Copies one element of f to h.
static inline void fe25n_set_lane(fe25n_t h, const fe25n_t f, int lane)
{
  for (int i = 0; i < 10; i++)
    h[2 * i + lane] = f[2 * i + lane];
}

// Carries limbs below 2^31.
static void fe25n_carry(fe25n_t h)
{
  for (int e = 0; e < 2; e++)
  {
    uint32_t c = 0;
    for (int i = 0; i < 10; i++)
    {
      int bits = 26 - (i & 1);
      uint32_t x = h[2 * i + e] + c;
      h[2 * i + e] = x & ((1U << bits) - 1);
      c = x >> bits;
    }
    h[e] += 19 * c;
    h[2 + e] += h[e] >> 26;
    h[e] &= FE25N_MASK26;
  }
}

// Lazy sum of two carried elements.
static inline void fe25n_add_lazy(fe25n_t h, const fe25n_t f, const fe25n_t g)
{
  for (int i = 0; i < 10; i++)
    vst1_u32(h + 2 * i, vadd_u32(vld1_u32(f + 2 * i), vld1_u32(g + 2 * i)));
}

// Lazy difference of two carried elements: f - g + 2p.
static inline void fe25n_sub_lazy(fe25n_t h, const fe25n_t f, const fe25n_t g)
{
  for (int i = 0; i < 10; i++)
    vst1_u32(h + 2 * i, vsub_u32(vadd_u32(vld1_u32(f + 2 * i), vld1_u32(fe25n_P2 + 2 * i)), vld1_u32(g + 2 * i)));
}

// Carried sum of two carried elements.
static inline void fe25n_add(fe25n_t h, const fe25n_t f, const fe25n_t g)
{
  fe25n_add_lazy(h, f, g);
  fe25n_carry(h);
}

// Carried difference of two carried elements.
static inline void fe25n_sub(fe25n_t h, const fe25n_t f, const fe25n_t g)
{
  fe25n_sub_lazy(h, f, g);
  fe25n_carry(h);
}

// hi += lo >> bits, then lo keeps its low bits
#define FE25N_CARRY64(lo, hi, bits, mask) \
  do \
  { \
    hi = vsraq_n_u64(hi, lo, bits); \
    lo = vandq_u64(lo, mask); \
  } while (0)

// Carries the 64-bit sums h0..h9 and stores them.
// A limb that gets a carry after it gave one is masked at once: limbs 0, 1, 4 and 5.
// The other masks wait until two limbs are in one vector. Limbs 1 and 5 keep their last carry.
#define FE25N_STORE2(mem, lo, hi, mask) \
  vst1q_u32(mem, vandq_u32(vuzp1q_u32(vreinterpretq_u32_u64(lo), vreinterpretq_u32_u64(hi)), mask))

#define FE25N_REDUCE(h) \
  do \
  { \
    const uint64x2_t m26 = vdupq_n_u64(FE25N_MASK26), m25 = vdupq_n_u64(FE25N_MASK25); \
    const uint32x4_t mask_both = {FE25N_MASK26, FE25N_MASK26, FE25N_MASK25, FE25N_MASK25}; \
    const uint32x4_t mask_even = {FE25N_MASK26, FE25N_MASK26, ~0U, ~0U}; \
    uint64x2_t c; \
    FE25N_CARRY64(h0, h1, 26, m26); FE25N_CARRY64(h4, h5, 26, m26); \
    FE25N_CARRY64(h1, h2, 25, m25); FE25N_CARRY64(h5, h6, 25, m25); \
    h3 = vsraq_n_u64(h3, h2, 26); h7 = vsraq_n_u64(h7, h6, 26); \
    h4 = vsraq_n_u64(h4, h3, 25); h8 = vsraq_n_u64(h8, h7, 25); \
    h5 = vsraq_n_u64(h5, h4, 26); h9 = vsraq_n_u64(h9, h8, 26); \
    /* h0 += 19 * (h9 >> 25), as 16c + 16c / 8 + 16c / 16 */ \
    c = vshlq_n_u64(vshrq_n_u64(h9, 25), 4); \
    h0 = vaddq_u64(h0, c); h0 = vsraq_n_u64(h0, c, 3); h0 = vsraq_n_u64(h0, c, 4); \
    h1 = vsraq_n_u64(h1, h0, 26); \
    FE25N_STORE2(h, h0, h1, mask_even); \
    FE25N_STORE2(h + 4, h2, h3, mask_both); \
    FE25N_STORE2(h + 8, h4, h5, mask_even); \
    FE25N_STORE2(h + 12, h6, h7, mask_both); \
    FE25N_STORE2(h + 16, h8, h9, mask_both); \
  } while (0)

// The product f[i] * g[j] goes to limb (i + j) mod 10. It counts twice if i and j are odd,
// and 19 times if i + j >= 10.

// Carried product.
FE25N_HOT void fe25n_mul(fe25n_t h, const fe25n_t fm, const fe25n_t gm)
{
  FE25N_LOAD(f, fm);
  FE25N_LOAD(g, gm);
  uint32x2_t g19[10], f2[10];
  uint64x2_t h0, h1, h2, h3, h4, h5, h6, h7, h8, h9;
  for (int i = 1; i < 10; i++)
    g19[i] = vmul_n_u32(g[i], 19);
  for (int i = 1; i < 10; i += 2)
    f2[i] = vshl_n_u32(f[i], 1);
  h0 = vmull_u32(f[0], g[0]); h0 = vmlal_u32(h0, f2[1], g19[9]); h0 = vmlal_u32(h0, f[2], g19[8]);
  h0 = vmlal_u32(h0, f2[3], g19[7]); h0 = vmlal_u32(h0, f[4], g19[6]); h0 = vmlal_u32(h0, f2[5], g19[5]);
  h0 = vmlal_u32(h0, f[6], g19[4]); h0 = vmlal_u32(h0, f2[7], g19[3]); h0 = vmlal_u32(h0, f[8], g19[2]);
  h0 = vmlal_u32(h0, f2[9], g19[1]); h1 = vmull_u32(f[0], g[1]); h1 = vmlal_u32(h1, f[1], g[0]);
  h1 = vmlal_u32(h1, f[2], g19[9]); h1 = vmlal_u32(h1, f[3], g19[8]); h1 = vmlal_u32(h1, f[4], g19[7]);
  h1 = vmlal_u32(h1, f[5], g19[6]); h1 = vmlal_u32(h1, f[6], g19[5]); h1 = vmlal_u32(h1, f[7], g19[4]);
  h1 = vmlal_u32(h1, f[8], g19[3]); h1 = vmlal_u32(h1, f[9], g19[2]); h2 = vmull_u32(f[0], g[2]);
  h2 = vmlal_u32(h2, f2[1], g[1]); h2 = vmlal_u32(h2, f[2], g[0]); h2 = vmlal_u32(h2, f2[3], g19[9]);
  h2 = vmlal_u32(h2, f[4], g19[8]); h2 = vmlal_u32(h2, f2[5], g19[7]); h2 = vmlal_u32(h2, f[6], g19[6]);
  h2 = vmlal_u32(h2, f2[7], g19[5]); h2 = vmlal_u32(h2, f[8], g19[4]); h2 = vmlal_u32(h2, f2[9], g19[3]);
  h3 = vmull_u32(f[0], g[3]); h3 = vmlal_u32(h3, f[1], g[2]); h3 = vmlal_u32(h3, f[2], g[1]);
  h3 = vmlal_u32(h3, f[3], g[0]); h3 = vmlal_u32(h3, f[4], g19[9]); h3 = vmlal_u32(h3, f[5], g19[8]);
  h3 = vmlal_u32(h3, f[6], g19[7]); h3 = vmlal_u32(h3, f[7], g19[6]); h3 = vmlal_u32(h3, f[8], g19[5]);
  h3 = vmlal_u32(h3, f[9], g19[4]); h4 = vmull_u32(f[0], g[4]); h4 = vmlal_u32(h4, f2[1], g[3]);
  h4 = vmlal_u32(h4, f[2], g[2]); h4 = vmlal_u32(h4, f2[3], g[1]); h4 = vmlal_u32(h4, f[4], g[0]);
  h4 = vmlal_u32(h4, f2[5], g19[9]); h4 = vmlal_u32(h4, f[6], g19[8]); h4 = vmlal_u32(h4, f2[7], g19[7]);
  h4 = vmlal_u32(h4, f[8], g19[6]); h4 = vmlal_u32(h4, f2[9], g19[5]); h5 = vmull_u32(f[0], g[5]);
  h5 = vmlal_u32(h5, f[1], g[4]); h5 = vmlal_u32(h5, f[2], g[3]); h5 = vmlal_u32(h5, f[3], g[2]);
  h5 = vmlal_u32(h5, f[4], g[1]); h5 = vmlal_u32(h5, f[5], g[0]); h5 = vmlal_u32(h5, f[6], g19[9]);
  h5 = vmlal_u32(h5, f[7], g19[8]); h5 = vmlal_u32(h5, f[8], g19[7]); h5 = vmlal_u32(h5, f[9], g19[6]);
  h6 = vmull_u32(f[0], g[6]); h6 = vmlal_u32(h6, f2[1], g[5]); h6 = vmlal_u32(h6, f[2], g[4]);
  h6 = vmlal_u32(h6, f2[3], g[3]); h6 = vmlal_u32(h6, f[4], g[2]); h6 = vmlal_u32(h6, f2[5], g[1]);
  h6 = vmlal_u32(h6, f[6], g[0]); h6 = vmlal_u32(h6, f2[7], g19[9]); h6 = vmlal_u32(h6, f[8], g19[8]);
  h6 = vmlal_u32(h6, f2[9], g19[7]); h7 = vmull_u32(f[0], g[7]); h7 = vmlal_u32(h7, f[1], g[6]);
  h7 = vmlal_u32(h7, f[2], g[5]); h7 = vmlal_u32(h7, f[3], g[4]); h7 = vmlal_u32(h7, f[4], g[3]);
  h7 = vmlal_u32(h7, f[5], g[2]); h7 = vmlal_u32(h7, f[6], g[1]); h7 = vmlal_u32(h7, f[7], g[0]);
  h7 = vmlal_u32(h7, f[8], g19[9]); h7 = vmlal_u32(h7, f[9], g19[8]); h8 = vmull_u32(f[0], g[8]);
  h8 = vmlal_u32(h8, f2[1], g[7]); h8 = vmlal_u32(h8, f[2], g[6]); h8 = vmlal_u32(h8, f2[3], g[5]);
  h8 = vmlal_u32(h8, f[4], g[4]); h8 = vmlal_u32(h8, f2[5], g[3]); h8 = vmlal_u32(h8, f[6], g[2]);
  h8 = vmlal_u32(h8, f2[7], g[1]); h8 = vmlal_u32(h8, f[8], g[0]); h8 = vmlal_u32(h8, f2[9], g19[9]);
  h9 = vmull_u32(f[0], g[9]); h9 = vmlal_u32(h9, f[1], g[8]); h9 = vmlal_u32(h9, f[2], g[7]);
  h9 = vmlal_u32(h9, f[3], g[6]); h9 = vmlal_u32(h9, f[4], g[5]); h9 = vmlal_u32(h9, f[5], g[4]);
  h9 = vmlal_u32(h9, f[6], g[3]); h9 = vmlal_u32(h9, f[7], g[2]); h9 = vmlal_u32(h9, f[8], g[1]);
  h9 = vmlal_u32(h9, f[9], g[0]);
  FE25N_REDUCE(h);
}

// Multiples for a square: f2 = 2f, fw = 19f for even limbs and 38f for odd limbs.
#define FE25N_SQ_MULTIPLES(f) \
  uint32x2_t f2[10], fw[10]; \
  for (int i = 0; i < 8; i++) \
    f2[i] = vshl_n_u32(f[i], 1); \
  fw[6] = vmul_n_u32(f[6], 19); \
  fw[8] = vmul_n_u32(f[8], 19); \
  fw[5] = vmul_n_u32(f[5], 38); \
  fw[7] = vmul_n_u32(f[7], 38); \
  fw[9] = vmul_n_u32(f[9], 38)

// Sums of the square.
#define FE25N_SQ_SUMS(fm) \
  FE25N_LOAD(f, fm); \
  FE25N_SQ_MULTIPLES(f); \
  uint64x2_t h0, h1, h2, h3, h4, h5, h6, h7, h8, h9; \
  h0 = vmull_u32(f[0], f[0]); h0 = vmlal_u32(h0, f2[1], fw[9]); h0 = vmlal_u32(h0, f2[2], fw[8]); \
  h0 = vmlal_u32(h0, f2[3], fw[7]); h0 = vmlal_u32(h0, f2[4], fw[6]); h0 = vmlal_u32(h0, f[5], fw[5]); \
  h1 = vmull_u32(f2[0], f[1]); h1 = vmlal_u32(h1, f[2], fw[9]); h1 = vmlal_u32(h1, f2[3], fw[8]); \
  h1 = vmlal_u32(h1, f[4], fw[7]); h1 = vmlal_u32(h1, f2[5], fw[6]); h2 = vmull_u32(f2[0], f[2]); \
  h2 = vmlal_u32(h2, f2[1], f[1]); h2 = vmlal_u32(h2, f2[3], fw[9]); h2 = vmlal_u32(h2, f2[4], fw[8]); \
  h2 = vmlal_u32(h2, f2[5], fw[7]); h2 = vmlal_u32(h2, f[6], fw[6]); h3 = vmull_u32(f2[0], f[3]); \
  h3 = vmlal_u32(h3, f2[1], f[2]); h3 = vmlal_u32(h3, f[4], fw[9]); h3 = vmlal_u32(h3, f2[5], fw[8]); \
  h3 = vmlal_u32(h3, f[6], fw[7]); h4 = vmull_u32(f2[0], f[4]); h4 = vmlal_u32(h4, f2[1], f2[3]); \
  h4 = vmlal_u32(h4, f[2], f[2]); h4 = vmlal_u32(h4, f2[5], fw[9]); h4 = vmlal_u32(h4, f2[6], fw[8]); \
  h4 = vmlal_u32(h4, f[7], fw[7]); h5 = vmull_u32(f2[0], f[5]); h5 = vmlal_u32(h5, f2[1], f[4]); \
  h5 = vmlal_u32(h5, f2[2], f[3]); h5 = vmlal_u32(h5, f[6], fw[9]); h5 = vmlal_u32(h5, f2[7], fw[8]); \
  h6 = vmull_u32(f2[0], f[6]); h6 = vmlal_u32(h6, f2[1], f2[5]); h6 = vmlal_u32(h6, f2[2], f[4]); \
  h6 = vmlal_u32(h6, f2[3], f[3]); h6 = vmlal_u32(h6, f2[7], fw[9]); h6 = vmlal_u32(h6, f[8], fw[8]); \
  h7 = vmull_u32(f2[0], f[7]); h7 = vmlal_u32(h7, f2[1], f[6]); h7 = vmlal_u32(h7, f2[2], f[5]); \
  h7 = vmlal_u32(h7, f2[3], f[4]); h7 = vmlal_u32(h7, f[8], fw[9]); h8 = vmull_u32(f2[0], f[8]); \
  h8 = vmlal_u32(h8, f2[1], f2[7]); h8 = vmlal_u32(h8, f2[2], f[6]); h8 = vmlal_u32(h8, f2[3], f2[5]); \
  h8 = vmlal_u32(h8, f[4], f[4]); h8 = vmlal_u32(h8, f[9], fw[9]); h9 = vmull_u32(f2[0], f[9]); \
  h9 = vmlal_u32(h9, f2[1], f[8]); h9 = vmlal_u32(h9, f2[2], f[7]); h9 = vmlal_u32(h9, f2[3], f[6]); \
  h9 = vmlal_u32(h9, f2[4], f[5]);

// Carried square.
FE25N_HOT void fe25n_sq(fe25n_t h, const fe25n_t fm)
{
  FE25N_SQ_SUMS(fm)
  FE25N_REDUCE(h);
}

static void fe25n_sqn(fe25n_t h, const fe25n_t f, int n)
{
  fe25n_sq(h, f);
  while (--n)
    fe25n_sq(h, h);
}

// out = z^(p - 2)
static void fe25n_invert(fe25n_t out, const fe25n_t z)
{
  fe25n_t t0, t1, t2, t3;
  fe25n_sq(t0, z); fe25n_sqn(t1, t0, 2); fe25n_mul(t1, z, t1); fe25n_mul(t0, t0, t1);
  fe25n_sq(t2, t0); fe25n_mul(t1, t1, t2);
  fe25n_sqn(t2, t1, 5); fe25n_mul(t1, t2, t1);
  fe25n_sqn(t2, t1, 10); fe25n_mul(t2, t2, t1);
  fe25n_sqn(t3, t2, 20); fe25n_mul(t2, t3, t2);
  fe25n_sqn(t2, t2, 10); fe25n_mul(t1, t2, t1);
  fe25n_sqn(t2, t1, 50); fe25n_mul(t2, t2, t1);
  fe25n_sqn(t3, t2, 100); fe25n_mul(t2, t3, t2);
  fe25n_sqn(t2, t2, 50); fe25n_mul(t1, t2, t1);
  fe25n_sqn(t1, t1, 5); fe25n_mul(out, t1, t0);
}

// First 8 bytes of the encoded elements. The input is carried.
// The result is wrong only for values in [p, 2^255 + 2^44).
static inline fe25n_low_t fe25n_low64(const fe25n_t f)
{
  uint64x2_t low = vaddq_u64(vmovl_u32(vld1_u32(f)), vshll_n_u32(vld1_u32(f + 2), 26));
  return vaddq_u64(low, vshlq_n_u64(vmovl_u32(vld1_u32(f + 4)), 51));
}

// w = 4p - a - b for fe25n_sq_diff_low64(). a and b are carried. The carry is always 0.
static inline unsigned fe25n_wsum(fe25n_t w, const fe25n_t a, const fe25n_t b)
{
  for (int i = 0; i < 10; i++)
    vst1_u32(w + 2 * i, vsub_u32(vsub_u32(vld1_u32(fe25n_P4 + 2 * i), vld1_u32(a + 2 * i)), vld1_u32(b + 2 * i)));
  return 0;
}

// low = first 8 bytes of the encoded value of the sums h0..h9 plus w.
// The sums are not carried: only the first 3 limbs and the multiple of 2^255 count.
// The result is wrong only if the value without that multiple is 2^255 - 2^45 or more.
#define FE25N_DIFF_LOW64(low, w) \
  do \
  { \
    uint64x2_t q; \
    h0 = vaddw_u32(h0, w[0]); h1 = vaddw_u32(h1, w[1]); h2 = vaddw_u32(h2, w[2]); h3 = vaddw_u32(h3, w[3]); h4 = vaddw_u32(h4, w[4]); \
    h5 = vaddw_u32(h5, w[5]); h6 = vaddw_u32(h6, w[6]); h7 = vaddw_u32(h7, w[7]); h8 = vaddw_u32(h8, w[8]); h9 = vaddw_u32(h9, w[9]); \
    low = vaddq_u64(vaddq_u64(h0, vshlq_n_u64(h1, 26)), vshlq_n_u64(h2, 51)); \
    q = vsraq_n_u64(h1, h0, 26); \
    q = vsraq_n_u64(h2, q, 25); \
    q = vsraq_n_u64(h3, q, 26); \
    q = vsraq_n_u64(h4, q, 25); \
    q = vsraq_n_u64(h5, q, 26); \
    q = vsraq_n_u64(h6, q, 25); \
    q = vsraq_n_u64(h7, q, 26); \
    q = vsraq_n_u64(h8, q, 25); \
    q = vsraq_n_u64(h9, q, 26); \
    /* value = low + 19 * (q >> 25), as 16c + 16c / 8 + 16c / 16 */ \
    q = vshlq_n_u64(vshrq_n_u64(q, 25), 4); \
    low = vaddq_u64(low, q); \
    low = vsraq_n_u64(low, q, 3); \
    low = vsraq_n_u64(low, q, 4); \
  } while (0)

// First 8 bytes of the encoded f^2 - a - b. w comes from fe25n_wsum().
FE25N_HOT fe25n_low_t fe25n_sq_diff_low64(const fe25n_t fm, const fe25n_t wm, unsigned carry)
{
  uint64x2_t low;
  (void)carry;
  FE25N_SQ_SUMS(fm)
  FE25N_LOAD(w, wm);
  FE25N_DIFF_LOW64(low, w);
  return low;
}
