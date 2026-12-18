// Field arithmetic for GF(2^255 - 19) with 4 elements side by side: 2 in scalar registers (fe51.h)
// and 2 in NEON vectors (fe25_neon.h). Include both files first.
// A core with a fast 64-bit multiplier and out-of-order execution runs the scalar multipliers
// and the NEON multiplier at the same time. For that, the product sums of both kinds alternate
// statement by statement. A scalar product after a complete NEON product does not overlap.
// GCC then orders the instructions. The measured gain is for GCC with its instruction scheduling.

#define fem_LANES 4
// The scalar elements come first. With the NEON elements first, GCC 16 warns about
// a read past the first member where a function gets the complete struct.
typedef struct
{
  fe51_t a, b;
  fe25n_t n;
} fem_t[1];
typedef struct
{
  uint64_t v[4];
} fem_low_t;
#define fem_low_lane(x, lane) ((x).v[lane])

#define FEM_HOT static inline __attribute__((always_inline))

static const fem_t fem_ONE = {{{1}, {1}, {FE25N_BOTH(1)}}};
static const fem_t fem_A = {{{486662}, {486662}, {FE25N_BOTH(486662)}}};
static const fem_t fem_A2 = {{{2 * 486662}, {2 * 486662}, {FE25N_BOTH(2 * 486662)}}};

static inline void fem_copy(fem_t h, const fem_t f)
{
  *h = *f;
}

// All elements get the value of f.
static inline void fem_from_fe51(fem_t h, const fe51_t f)
{
  fe51_copy(h->a, f);
  fe51_copy(h->b, f);
  fe25n_from_fe51(h->n, f);
}

// Copies one element of f to h. The lanes are a, b and the two elements of n.
static inline void fem_set_lane(fem_t h, const fem_t f, int lane)
{
  if (lane == 0)
    fe51_copy(h->a, f->a);
  else if (lane == 1)
    fe51_copy(h->b, f->b);
  else
    fe25n_set_lane(h->n, f->n, lane - 2);
}

#define FEM_EACH(op) \
  static inline void fem_##op(fem_t h, const fem_t f, const fem_t g) \
  { \
    fe51_##op(h->a, f->a, g->a); \
    fe51_##op(h->b, f->b, g->b); \
    fe25n_##op(h->n, f->n, g->n); \
  }
FEM_EACH(add_lazy)
FEM_EACH(sub_lazy)
FEM_EACH(add)
FEM_EACH(sub)

// Limbs of the scalar element e for a product: e##f0..e##f4 and e##g0..e##g4 with their multiples of 19.
#define FEM_LOAD_MUL(e, f, g) \
  uint64_t e##f0 = f[0], e##f1 = f[1], e##f2 = f[2], e##f3 = f[3], e##f4 = f[4]; \
  uint64_t e##g0 = g[0], e##g1 = g[1], e##g2 = g[2], e##g3 = g[3], e##g4 = g[4]; \
  uint64_t e##g1_19 = e##g1 * 19, e##g2_19 = e##g2 * 19, e##g3_19 = e##g3 * 19, e##g4_19 = e##g4 * 19; \
  fe51_u128 e##t0, e##t1, e##t2, e##t3, e##t4

#define FEM_LOAD_SQ(e, f) \
  uint64_t e##f0 = f[0], e##f1 = f[1], e##f2 = f[2], e##f3 = f[3], e##f4 = f[4]; \
  uint64_t e##f0_2 = e##f0 * 2, e##f1_2 = e##f1 * 2, e##f1_38 = e##f1 * 38, e##f2_38 = e##f2 * 38; \
  uint64_t e##f3_38 = e##f3 * 38, e##f3_19 = e##f3 * 19, e##f4_19 = e##f4 * 19; \
  fe51_u128 e##t0, e##t1, e##t2, e##t3, e##t4

// Carries the sums of one scalar element and stores them.
#define FEM_REDUCE(e, dst) \
  do \
  { \
    fe51_u128 t0 = e##t0, t1 = e##t1, t2 = e##t2, t3 = e##t3, t4 = e##t4; \
    uint64_t *out = dst; \
    FE51_REDUCE(out); \
  } while (0)

// Carried product.
FEM_HOT void fem_mul(fem_t hm, const fem_t fm, const fem_t gm)
{
  FE25N_LOAD(f, fm->n);
  FE25N_LOAD(g, gm->n);
  uint32x2_t g19[10], f2[10];
  uint64x2_t h0, h1, h2, h3, h4, h5, h6, h7, h8, h9;
  FEM_LOAD_MUL(a, fm->a, gm->a);
  FEM_LOAD_MUL(b, fm->b, gm->b);
  uint32_t *hn = hm->n;
  for (int i = 1; i < 10; i++)
    g19[i] = vmul_n_u32(g[i], 19);
  for (int i = 1; i < 10; i += 2)
    f2[i] = vshl_n_u32(f[i], 1);
  h0 = vmull_u32(f[0], g[0]); h1 = vmull_u32(f[0], g[1]); at0 = (fe51_u128)af0 * ag0;
  h2 = vmull_u32(f[0], g[2]); h3 = vmull_u32(f[0], g[3]); bt0 = (fe51_u128)bf0 * bg0;
  h4 = vmull_u32(f[0], g[4]); h5 = vmull_u32(f[0], g[5]); at1 = (fe51_u128)af0 * ag1;
  h6 = vmull_u32(f[0], g[6]); h7 = vmull_u32(f[0], g[7]); bt1 = (fe51_u128)bf0 * bg1;
  h8 = vmull_u32(f[0], g[8]); h9 = vmull_u32(f[0], g[9]); at2 = (fe51_u128)af0 * ag2;
  h1 = vmlal_u32(h1, f[1], g[0]); h2 = vmlal_u32(h2, f2[1], g[1]); bt2 = (fe51_u128)bf0 * bg2;
  h3 = vmlal_u32(h3, f[1], g[2]); h4 = vmlal_u32(h4, f2[1], g[3]); at3 = (fe51_u128)af0 * ag3;
  h5 = vmlal_u32(h5, f[1], g[4]); h6 = vmlal_u32(h6, f2[1], g[5]); bt3 = (fe51_u128)bf0 * bg3;
  h7 = vmlal_u32(h7, f[1], g[6]); h8 = vmlal_u32(h8, f2[1], g[7]); at4 = (fe51_u128)af0 * ag4;
  h9 = vmlal_u32(h9, f[1], g[8]); h0 = vmlal_u32(h0, f2[1], g19[9]); bt4 = (fe51_u128)bf0 * bg4;
  h2 = vmlal_u32(h2, f[2], g[0]); h3 = vmlal_u32(h3, f[2], g[1]); at1 += (fe51_u128)af1 * ag0;
  h4 = vmlal_u32(h4, f[2], g[2]); h5 = vmlal_u32(h5, f[2], g[3]); bt1 += (fe51_u128)bf1 * bg0;
  h6 = vmlal_u32(h6, f[2], g[4]); h7 = vmlal_u32(h7, f[2], g[5]); at2 += (fe51_u128)af1 * ag1;
  h8 = vmlal_u32(h8, f[2], g[6]); h9 = vmlal_u32(h9, f[2], g[7]); bt2 += (fe51_u128)bf1 * bg1;
  h0 = vmlal_u32(h0, f[2], g19[8]); h1 = vmlal_u32(h1, f[2], g19[9]); at3 += (fe51_u128)af1 * ag2;
  h3 = vmlal_u32(h3, f[3], g[0]); h4 = vmlal_u32(h4, f2[3], g[1]); bt3 += (fe51_u128)bf1 * bg2;
  h5 = vmlal_u32(h5, f[3], g[2]); h6 = vmlal_u32(h6, f2[3], g[3]); at4 += (fe51_u128)af1 * ag3;
  h7 = vmlal_u32(h7, f[3], g[4]); h8 = vmlal_u32(h8, f2[3], g[5]); bt4 += (fe51_u128)bf1 * bg3;
  h9 = vmlal_u32(h9, f[3], g[6]); h0 = vmlal_u32(h0, f2[3], g19[7]); at0 += (fe51_u128)af1 * ag4_19;
  h1 = vmlal_u32(h1, f[3], g19[8]); h2 = vmlal_u32(h2, f2[3], g19[9]); bt0 += (fe51_u128)bf1 * bg4_19;
  h4 = vmlal_u32(h4, f[4], g[0]); h5 = vmlal_u32(h5, f[4], g[1]); at2 += (fe51_u128)af2 * ag0;
  h6 = vmlal_u32(h6, f[4], g[2]); h7 = vmlal_u32(h7, f[4], g[3]); bt2 += (fe51_u128)bf2 * bg0;
  h8 = vmlal_u32(h8, f[4], g[4]); h9 = vmlal_u32(h9, f[4], g[5]); at3 += (fe51_u128)af2 * ag1;
  h0 = vmlal_u32(h0, f[4], g19[6]); h1 = vmlal_u32(h1, f[4], g19[7]); bt3 += (fe51_u128)bf2 * bg1;
  h2 = vmlal_u32(h2, f[4], g19[8]); h3 = vmlal_u32(h3, f[4], g19[9]); at4 += (fe51_u128)af2 * ag2;
  h5 = vmlal_u32(h5, f[5], g[0]); h6 = vmlal_u32(h6, f2[5], g[1]); bt4 += (fe51_u128)bf2 * bg2;
  h7 = vmlal_u32(h7, f[5], g[2]); h8 = vmlal_u32(h8, f2[5], g[3]); at0 += (fe51_u128)af2 * ag3_19;
  h9 = vmlal_u32(h9, f[5], g[4]); h0 = vmlal_u32(h0, f2[5], g19[5]); bt0 += (fe51_u128)bf2 * bg3_19;
  h1 = vmlal_u32(h1, f[5], g19[6]); h2 = vmlal_u32(h2, f2[5], g19[7]); at1 += (fe51_u128)af2 * ag4_19;
  h3 = vmlal_u32(h3, f[5], g19[8]); h4 = vmlal_u32(h4, f2[5], g19[9]); bt1 += (fe51_u128)bf2 * bg4_19;
  h6 = vmlal_u32(h6, f[6], g[0]); h7 = vmlal_u32(h7, f[6], g[1]); at3 += (fe51_u128)af3 * ag0;
  h8 = vmlal_u32(h8, f[6], g[2]); h9 = vmlal_u32(h9, f[6], g[3]); bt3 += (fe51_u128)bf3 * bg0;
  h0 = vmlal_u32(h0, f[6], g19[4]); h1 = vmlal_u32(h1, f[6], g19[5]); at4 += (fe51_u128)af3 * ag1;
  h2 = vmlal_u32(h2, f[6], g19[6]); h3 = vmlal_u32(h3, f[6], g19[7]); bt4 += (fe51_u128)bf3 * bg1;
  h4 = vmlal_u32(h4, f[6], g19[8]); h5 = vmlal_u32(h5, f[6], g19[9]); at0 += (fe51_u128)af3 * ag2_19;
  h7 = vmlal_u32(h7, f[7], g[0]); h8 = vmlal_u32(h8, f2[7], g[1]); bt0 += (fe51_u128)bf3 * bg2_19;
  h9 = vmlal_u32(h9, f[7], g[2]); h0 = vmlal_u32(h0, f2[7], g19[3]); at1 += (fe51_u128)af3 * ag3_19;
  h1 = vmlal_u32(h1, f[7], g19[4]); h2 = vmlal_u32(h2, f2[7], g19[5]); bt1 += (fe51_u128)bf3 * bg3_19;
  h3 = vmlal_u32(h3, f[7], g19[6]); h4 = vmlal_u32(h4, f2[7], g19[7]); at2 += (fe51_u128)af3 * ag4_19;
  h5 = vmlal_u32(h5, f[7], g19[8]); h6 = vmlal_u32(h6, f2[7], g19[9]); bt2 += (fe51_u128)bf3 * bg4_19;
  h8 = vmlal_u32(h8, f[8], g[0]); h9 = vmlal_u32(h9, f[8], g[1]); at4 += (fe51_u128)af4 * ag0;
  h0 = vmlal_u32(h0, f[8], g19[2]); h1 = vmlal_u32(h1, f[8], g19[3]); bt4 += (fe51_u128)bf4 * bg0;
  h2 = vmlal_u32(h2, f[8], g19[4]); h3 = vmlal_u32(h3, f[8], g19[5]); at0 += (fe51_u128)af4 * ag1_19;
  h4 = vmlal_u32(h4, f[8], g19[6]); h5 = vmlal_u32(h5, f[8], g19[7]); bt0 += (fe51_u128)bf4 * bg1_19;
  h6 = vmlal_u32(h6, f[8], g19[8]); h7 = vmlal_u32(h7, f[8], g19[9]); at1 += (fe51_u128)af4 * ag2_19;
  h9 = vmlal_u32(h9, f[9], g[0]); h0 = vmlal_u32(h0, f2[9], g19[1]); bt1 += (fe51_u128)bf4 * bg2_19;
  h1 = vmlal_u32(h1, f[9], g19[2]); h2 = vmlal_u32(h2, f2[9], g19[3]); at2 += (fe51_u128)af4 * ag3_19;
  h3 = vmlal_u32(h3, f[9], g19[4]); h4 = vmlal_u32(h4, f2[9], g19[5]); bt2 += (fe51_u128)bf4 * bg3_19;
  h5 = vmlal_u32(h5, f[9], g19[6]); h6 = vmlal_u32(h6, f2[9], g19[7]); at3 += (fe51_u128)af4 * ag4_19;
  h7 = vmlal_u32(h7, f[9], g19[8]); h8 = vmlal_u32(h8, f2[9], g19[9]); bt3 += (fe51_u128)bf4 * bg4_19;
  FE25N_REDUCE(hn);
  FEM_REDUCE(a, hm->a);
  FEM_REDUCE(b, hm->b);
}

#define FEM_SQ_SUMS(fm) \
  FE25N_LOAD(f, fm->n); \
  FE25N_SQ_MULTIPLES(f); \
  uint64x2_t h0, h1, h2, h3, h4, h5, h6, h7, h8, h9; \
  FEM_LOAD_SQ(a, fm->a); \
  FEM_LOAD_SQ(b, fm->b); \
  h0 = vmull_u32(f[0], f[0]); h1 = vmull_u32(f2[0], f[1]); at0 = (fe51_u128)af0 * af0; \
  h2 = vmull_u32(f2[0], f[2]); h3 = vmull_u32(f2[0], f[3]); bt0 = (fe51_u128)bf0 * bf0; \
  h4 = vmull_u32(f2[0], f[4]); h5 = vmull_u32(f2[0], f[5]); at1 = (fe51_u128)af0_2 * af1; \
  h6 = vmull_u32(f2[0], f[6]); h7 = vmull_u32(f2[0], f[7]); bt1 = (fe51_u128)bf0_2 * bf1; \
  h8 = vmull_u32(f2[0], f[8]); h9 = vmull_u32(f2[0], f[9]); at2 = (fe51_u128)af0_2 * af2; \
  h2 = vmlal_u32(h2, f2[1], f[1]); bt2 = (fe51_u128)bf0_2 * bf2; \
  h3 = vmlal_u32(h3, f2[1], f[2]); h4 = vmlal_u32(h4, f2[1], f2[3]); at3 = (fe51_u128)af0_2 * af3; \
  h5 = vmlal_u32(h5, f2[1], f[4]); h6 = vmlal_u32(h6, f2[1], f2[5]); bt3 = (fe51_u128)bf0_2 * bf3; \
  h7 = vmlal_u32(h7, f2[1], f[6]); h8 = vmlal_u32(h8, f2[1], f2[7]); at4 = (fe51_u128)af0_2 * af4; \
  h9 = vmlal_u32(h9, f2[1], f[8]); h0 = vmlal_u32(h0, f2[1], fw[9]); bt4 = (fe51_u128)bf0_2 * bf4; \
  h4 = vmlal_u32(h4, f[2], f[2]); h5 = vmlal_u32(h5, f2[2], f[3]); at0 += (fe51_u128)af1_38 * af4; \
  h6 = vmlal_u32(h6, f2[2], f[4]); bt0 += (fe51_u128)bf1_38 * bf4; \
  h7 = vmlal_u32(h7, f2[2], f[5]); h8 = vmlal_u32(h8, f2[2], f[6]); at1 += (fe51_u128)af2_38 * af4; \
  h9 = vmlal_u32(h9, f2[2], f[7]); h0 = vmlal_u32(h0, f2[2], fw[8]); bt1 += (fe51_u128)bf2_38 * bf4; \
  h1 = vmlal_u32(h1, f[2], fw[9]); h6 = vmlal_u32(h6, f2[3], f[3]); at2 += (fe51_u128)af1 * af1; \
  h7 = vmlal_u32(h7, f2[3], f[4]); h8 = vmlal_u32(h8, f2[3], f2[5]); bt2 += (fe51_u128)bf1 * bf1; \
  h9 = vmlal_u32(h9, f2[3], f[6]); h0 = vmlal_u32(h0, f2[3], fw[7]); at3 += (fe51_u128)af1_2 * af2; \
  h1 = vmlal_u32(h1, f2[3], fw[8]); bt3 += (fe51_u128)bf1_2 * bf2; \
  h2 = vmlal_u32(h2, f2[3], fw[9]); h8 = vmlal_u32(h8, f[4], f[4]); at4 += (fe51_u128)af1_2 * af3; \
  h9 = vmlal_u32(h9, f2[4], f[5]); h0 = vmlal_u32(h0, f2[4], fw[6]); bt4 += (fe51_u128)bf1_2 * bf3; \
  h1 = vmlal_u32(h1, f[4], fw[7]); h2 = vmlal_u32(h2, f2[4], fw[8]); at0 += (fe51_u128)af2_38 * af3; \
  h3 = vmlal_u32(h3, f[4], fw[9]); h0 = vmlal_u32(h0, f[5], fw[5]); bt0 += (fe51_u128)bf2_38 * bf3; \
  h1 = vmlal_u32(h1, f2[5], fw[6]); h2 = vmlal_u32(h2, f2[5], fw[7]); at1 += (fe51_u128)af3_19 * af3; \
  h3 = vmlal_u32(h3, f2[5], fw[8]); bt1 += (fe51_u128)bf3_19 * bf3; \
  h4 = vmlal_u32(h4, f2[5], fw[9]); h2 = vmlal_u32(h2, f[6], fw[6]); at2 += (fe51_u128)af3_38 * af4; \
  h3 = vmlal_u32(h3, f[6], fw[7]); h4 = vmlal_u32(h4, f2[6], fw[8]); bt2 += (fe51_u128)bf3_38 * bf4; \
  h5 = vmlal_u32(h5, f[6], fw[9]); h4 = vmlal_u32(h4, f[7], fw[7]); at3 += (fe51_u128)af4_19 * af4; \
  h5 = vmlal_u32(h5, f2[7], fw[8]); h6 = vmlal_u32(h6, f2[7], fw[9]); bt3 += (fe51_u128)bf4_19 * bf4; \
  h6 = vmlal_u32(h6, f[8], fw[8]); h7 = vmlal_u32(h7, f[8], fw[9]); at4 += (fe51_u128)af2 * af2; \
  h8 = vmlal_u32(h8, f[9], fw[9]); bt4 += (fe51_u128)bf2 * bf2;

// Carried square.
FEM_HOT void fem_sq(fem_t hm, const fem_t fm)
{
  uint32_t *hn = hm->n;
  FEM_SQ_SUMS(fm)
  FE25N_REDUCE(hn);
  FEM_REDUCE(a, hm->a);
  FEM_REDUCE(b, hm->b);
}

static void fem_sqn(fem_t h, const fem_t f, int n)
{
  fem_sq(h, f);
  while (--n)
    fem_sq(h, h);
}

// out = z^(p - 2)
static void fem_invert(fem_t out, const fem_t z)
{
  fem_t t0, t1, t2, t3;
  fem_sq(t0, z); fem_sqn(t1, t0, 2); fem_mul(t1, z, t1); fem_mul(t0, t0, t1);
  fem_sq(t2, t0); fem_mul(t1, t1, t2);
  fem_sqn(t2, t1, 5); fem_mul(t1, t2, t1);
  fem_sqn(t2, t1, 10); fem_mul(t2, t2, t1);
  fem_sqn(t3, t2, 20); fem_mul(t2, t3, t2);
  fem_sqn(t2, t2, 10); fem_mul(t1, t2, t1);
  fem_sqn(t2, t1, 50); fem_mul(t2, t2, t1);
  fem_sqn(t3, t2, 100); fem_mul(t2, t3, t2);
  fem_sqn(t2, t2, 50); fem_mul(t1, t2, t1);
  fem_sqn(t1, t1, 5); fem_mul(out, t1, t0);
}

// First 8 bytes of the encoded elements.
static inline fem_low_t fem_low64(const fem_t f)
{
  fem_low_t r;
  uint64x2_t low = fe25n_low64(f->n);
  r.v[0] = fe51_low64(f->a);
  r.v[1] = fe51_low64(f->b);
  r.v[2] = vgetq_lane_u64(low, 0);
  r.v[3] = vgetq_lane_u64(low, 1);
  return r;
}

// w for fem_sq_diff_low64(). a and b are carried. The carry is always 0.
static inline unsigned fem_wsum(fem_t w, const fem_t a, const fem_t b)
{
  fe51_wsum(w->a, a->a, b->a);
  fe51_wsum(w->b, a->b, b->b);
  fe25n_wsum(w->n, a->n, b->n);
  return 0;
}

// First 8 bytes of the encoded f^2 - a - b for the sum w of a and b from fem_wsum().
FEM_HOT fem_low_t fem_sq_diff_low64(const fem_t fm, const fem_t wm, unsigned carry)
{
  fem_low_t r;
  fe51_t la, lb;
  uint64x2_t low;
  (void)carry;
  FEM_SQ_SUMS(fm)
  FE25N_LOAD(w, wm->n);
  FE25N_DIFF_LOW64(low, w);
  FEM_REDUCE(a, la);
  FEM_REDUCE(b, lb);
  r.v[0] = fe51_diff_low64(la, wm->a, 0);
  r.v[1] = fe51_diff_low64(lb, wm->b, 0);
  r.v[2] = vgetq_lane_u64(low, 0);
  r.v[3] = vgetq_lane_u64(low, 1);
  return r;
}
