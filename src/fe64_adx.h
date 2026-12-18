// SPDX-License-Identifier: MIT
/*
 * Field arithmetic for GF(2^255 - 19) on x86-64 with mulx, adcx and adox:
 * 4 limbs of 64 bits. An element is any value below 2^256.
 *
 * hacl_fadd, hacl_fsub, hacl_fmul and hacl_fsqr come from Linux
 * lib/crypto/x86/curve25519.h (GPL-2.0 OR MIT), the verified HACL* code:
 *
 * Copyright (C) 2020 Jason A. Donenfeld <Jason@zx2c4.com>. All Rights Reserved.
 * Copyright (c) 2016-2020 INRIA, CMU and Microsoft Corporation
 */

#include <immintrin.h>

typedef uint64_t fe64_t[4];

// one element per field type: one search lane
#define fe64_LANES 1
typedef uint64_t fe64_low_t;
#define fe64_low_lane(x, lane) (x)

static const fe64_t fe64_ONE = {1, 0, 0, 0};
static const fe64_t fe64_A = {486662, 0, 0, 0};
static const fe64_t fe64_A2 = {2 * 486662, 0, 0, 0};
static const fe64_t fe64_BASE_U = {9, 0, 0, 0};
static const fe64_t fe64_BASE_V = {0x29e9c5a27eced3d9, 0x923d4d7e6d7c61b2, 0xe01edd2c7748d14c, 0x20ae19a1b8a086b4};

static inline void hacl_fadd(uint64_t *out, const uint64_t *f1, const uint64_t *f2)
{
	asm volatile(
		/* Compute the raw addition of f1 + f2 */
		"  movq 0(%0), %%r8;"
		"  addq 0(%2), %%r8;"
		"  movq 8(%0), %%r9;"
		"  adcxq 8(%2), %%r9;"
		"  movq 16(%0), %%r10;"
		"  adcxq 16(%2), %%r10;"
		"  movq 24(%0), %%r11;"
		"  adcxq 24(%2), %%r11;"

		/* Wrap the result back into the field */

		/* Step 1: Compute carry*38 */
		"  mov $0, %%rax;"
		"  mov $38, %0;"
		"  cmovc %0, %%rax;"

		/* Step 2: Add carry*38 to the original sum */
		"  xor %%ecx, %%ecx;"
		"  add %%rax, %%r8;"
		"  adcx %%rcx, %%r9;"
		"  movq %%r9, 8(%1);"
		"  adcx %%rcx, %%r10;"
		"  movq %%r10, 16(%1);"
		"  adcx %%rcx, %%r11;"
		"  movq %%r11, 24(%1);"

		/* Step 3: Fold the carry bit back in; guaranteed not to carry at this point */
		"  mov $0, %%rax;"
		"  cmovc %0, %%rax;"
		"  add %%rax, %%r8;"
		"  movq %%r8, 0(%1);"
		: "+&r"(f2)
		: "r"(out), "r"(f1)
		: "%rax", "%rcx", "%r8", "%r9", "%r10", "%r11", "memory", "cc");
}

static inline void hacl_fsub(uint64_t *out, const uint64_t *f1, const uint64_t *f2)
{
	asm volatile(
		/* Compute the raw subtraction of f1-f2 */
		"  movq 0(%1), %%r8;"
		"  subq 0(%2), %%r8;"
		"  movq 8(%1), %%r9;"
		"  sbbq 8(%2), %%r9;"
		"  movq 16(%1), %%r10;"
		"  sbbq 16(%2), %%r10;"
		"  movq 24(%1), %%r11;"
		"  sbbq 24(%2), %%r11;"

		/* Wrap the result back into the field */

		/* Step 1: Compute carry*38 */
		"  mov $0, %%rax;"
		"  mov $38, %%rcx;"
		"  cmovc %%rcx, %%rax;"

		/* Step 2: Subtract carry*38 from the original difference */
		"  sub %%rax, %%r8;"
		"  sbb $0, %%r9;"
		"  sbb $0, %%r10;"
		"  sbb $0, %%r11;"

		/* Step 3: Fold the carry bit back in; guaranteed not to carry at this point */
		"  mov $0, %%rax;"
		"  cmovc %%rcx, %%rax;"
		"  sub %%rax, %%r8;"

		/* Store the result */
		"  movq %%r8, 0(%0);"
		"  movq %%r9, 8(%0);"
		"  movq %%r10, 16(%0);"
		"  movq %%r11, 24(%0);"
		:
		: "r"(out), "r"(f1), "r"(f2)
		: "%rax", "%rcx", "%r8", "%r9", "%r10", "%r11", "memory", "cc");
}

static inline void hacl_fmul(uint64_t *out, const uint64_t *f1, const uint64_t *f2, uint64_t *tmp)
{
	asm volatile(

		/* Compute the raw multiplication: tmp <- src1 * src2 */

		/* Compute src1[0] * src2 */
		"  movq 0(%0), %%rdx;"
		"  mulxq 0(%1), %%r8, %%r9;"
		"  xor %%r10d, %%r10d;"
		"  movq %%r8, 0(%2);"
		"  mulxq 8(%1), %%r10, %%r11;"
		"  adox %%r9, %%r10;"
		"  movq %%r10, 8(%2);"
		"  mulxq 16(%1), %%rbx, %%r13;"
		"  adox %%r11, %%rbx;"
		"  mulxq 24(%1), %%r14, %%rdx;"
		"  adox %%r13, %%r14;"
		"  mov $0, %%rax;"
		"  adox %%rdx, %%rax;"

		/* Compute src1[1] * src2 */
		"  movq 8(%0), %%rdx;"
		"  mulxq 0(%1), %%r8, %%r9;"
		"  xor %%r10d, %%r10d;"
		"  adcxq 8(%2), %%r8;"
		"  movq %%r8, 8(%2);"
		"  mulxq 8(%1), %%r10, %%r11;"
		"  adox %%r9, %%r10;"
		"  adcx %%rbx, %%r10;"
		"  movq %%r10, 16(%2);"
		"  mulxq 16(%1), %%rbx, %%r13;"
		"  adox %%r11, %%rbx;"
		"  adcx %%r14, %%rbx;"
		"  mov $0, %%r8;"
		"  mulxq 24(%1), %%r14, %%rdx;"
		"  adox %%r13, %%r14;"
		"  adcx %%rax, %%r14;"
		"  mov $0, %%rax;"
		"  adox %%rdx, %%rax;"
		"  adcx %%r8, %%rax;"

		/* Compute src1[2] * src2 */
		"  movq 16(%0), %%rdx;"
		"  mulxq 0(%1), %%r8, %%r9;"
		"  xor %%r10d, %%r10d;"
		"  adcxq 16(%2), %%r8;"
		"  movq %%r8, 16(%2);"
		"  mulxq 8(%1), %%r10, %%r11;"
		"  adox %%r9, %%r10;"
		"  adcx %%rbx, %%r10;"
		"  movq %%r10, 24(%2);"
		"  mulxq 16(%1), %%rbx, %%r13;"
		"  adox %%r11, %%rbx;"
		"  adcx %%r14, %%rbx;"
		"  mov $0, %%r8;"
		"  mulxq 24(%1), %%r14, %%rdx;"
		"  adox %%r13, %%r14;"
		"  adcx %%rax, %%r14;"
		"  mov $0, %%rax;"
		"  adox %%rdx, %%rax;"
		"  adcx %%r8, %%rax;"

		/* Compute src1[3] * src2 */
		"  movq 24(%0), %%rdx;"
		"  mulxq 0(%1), %%r8, %%r9;"
		"  xor %%r10d, %%r10d;"
		"  adcxq 24(%2), %%r8;"
		"  movq %%r8, 24(%2);"
		"  mulxq 8(%1), %%r10, %%r11;"
		"  adox %%r9, %%r10;"
		"  adcx %%rbx, %%r10;"
		"  movq %%r10, 32(%2);"
		"  mulxq 16(%1), %%rbx, %%r13;"
		"  adox %%r11, %%rbx;"
		"  adcx %%r14, %%rbx;"
		"  movq %%rbx, 40(%2);"
		"  mov $0, %%r8;"
		"  mulxq 24(%1), %%r14, %%rdx;"
		"  adox %%r13, %%r14;"
		"  adcx %%rax, %%r14;"
		"  movq %%r14, 48(%2);"
		"  mov $0, %%rax;"
		"  adox %%rdx, %%rax;"
		"  adcx %%r8, %%rax;"
		"  movq %%rax, 56(%2);"

		/* Line up pointers */
		"  mov %2, %0;"
		"  mov %3, %2;"

		/* Wrap the result back into the field */

		/* Step 1: Compute dst + carry == tmp_hi * 38 + tmp_lo */
		"  mov $38, %%rdx;"
		"  mulxq 32(%0), %%r8, %%r13;"
		"  xor %k1, %k1;"
		"  adoxq 0(%0), %%r8;"
		"  mulxq 40(%0), %%r9, %%rbx;"
		"  adcx %%r13, %%r9;"
		"  adoxq 8(%0), %%r9;"
		"  mulxq 48(%0), %%r10, %%r13;"
		"  adcx %%rbx, %%r10;"
		"  adoxq 16(%0), %%r10;"
		"  mulxq 56(%0), %%r11, %%rax;"
		"  adcx %%r13, %%r11;"
		"  adoxq 24(%0), %%r11;"
		"  adcx %1, %%rax;"
		"  adox %1, %%rax;"
		"  imul %%rdx, %%rax;"

		/* Step 2: Fold the carry back into dst */
		"  add %%rax, %%r8;"
		"  adcx %1, %%r9;"
		"  movq %%r9, 8(%2);"
		"  adcx %1, %%r10;"
		"  movq %%r10, 16(%2);"
		"  adcx %1, %%r11;"
		"  movq %%r11, 24(%2);"

		/* Step 3: Fold the carry bit back in; guaranteed not to carry at this point */
		"  mov $0, %%rax;"
		"  cmovc %%rdx, %%rax;"
		"  add %%rax, %%r8;"
		"  movq %%r8, 0(%2);"
		: "+&r"(f1), "+&r"(f2), "+&r"(tmp)
		: "r"(out)
		: "%rax", "%rbx", "%rdx", "%r8", "%r9", "%r10", "%r11", "%r13",
		  "%r14", "memory", "cc");
}

static inline void hacl_fsqr(uint64_t *out, const uint64_t *f, uint64_t *tmp)
{
	asm volatile(
		/* Compute the raw multiplication: tmp <- f * f */

		/* Step 1: Compute all partial products */
		"  movq 0(%0), %%rdx;" /* f[0] */
		"  mulxq 8(%0), %%r8, %%r14;"
		"  xor %%r15d, %%r15d;" /* f[1]*f[0] */
		"  mulxq 16(%0), %%r9, %%r10;"
		"  adcx %%r14, %%r9;" /* f[2]*f[0] */
		"  mulxq 24(%0), %%rax, %%rcx;"
		"  adcx %%rax, %%r10;" /* f[3]*f[0] */
		"  movq 24(%0), %%rdx;" /* f[3] */
		"  mulxq 8(%0), %%r11, %%rbx;"
		"  adcx %%rcx, %%r11;" /* f[1]*f[3] */
		"  mulxq 16(%0), %%rax, %%r13;"
		"  adcx %%rax, %%rbx;" /* f[2]*f[3] */
		"  movq 8(%0), %%rdx;"
		"  adcx %%r15, %%r13;" /* f1 */
		"  mulxq 16(%0), %%rax, %%rcx;"
		"  mov $0, %%r14;" /* f[2]*f[1] */

		/* Step 2: Compute two parallel carry chains */
		"  xor %%r15d, %%r15d;"
		"  adox %%rax, %%r10;"
		"  adcx %%r8, %%r8;"
		"  adox %%rcx, %%r11;"
		"  adcx %%r9, %%r9;"
		"  adox %%r15, %%rbx;"
		"  adcx %%r10, %%r10;"
		"  adox %%r15, %%r13;"
		"  adcx %%r11, %%r11;"
		"  adox %%r15, %%r14;"
		"  adcx %%rbx, %%rbx;"
		"  adcx %%r13, %%r13;"
		"  adcx %%r14, %%r14;"

		/* Step 3: Compute intermediate squares */
		"  movq 0(%0), %%rdx;"
		"  mulx %%rdx, %%rax, %%rcx;" /* f[0]^2 */
		"  movq %%rax, 0(%1);"
		"  add %%rcx, %%r8;"
		"  movq %%r8, 8(%1);"
		"  movq 8(%0), %%rdx;"
		"  mulx %%rdx, %%rax, %%rcx;" /* f[1]^2 */
		"  adcx %%rax, %%r9;"
		"  movq %%r9, 16(%1);"
		"  adcx %%rcx, %%r10;"
		"  movq %%r10, 24(%1);"
		"  movq 16(%0), %%rdx;"
		"  mulx %%rdx, %%rax, %%rcx;" /* f[2]^2 */
		"  adcx %%rax, %%r11;"
		"  movq %%r11, 32(%1);"
		"  adcx %%rcx, %%rbx;"
		"  movq %%rbx, 40(%1);"
		"  movq 24(%0), %%rdx;"
		"  mulx %%rdx, %%rax, %%rcx;" /* f[3]^2 */
		"  adcx %%rax, %%r13;"
		"  movq %%r13, 48(%1);"
		"  adcx %%rcx, %%r14;"
		"  movq %%r14, 56(%1);"

		/* Line up pointers */
		"  mov %1, %0;"
		"  mov %2, %1;"

		/* Wrap the result back into the field */

		/* Step 1: Compute dst + carry == tmp_hi * 38 + tmp_lo */
		"  mov $38, %%rdx;"
		"  mulxq 32(%0), %%r8, %%r13;"
		"  xor %%ecx, %%ecx;"
		"  adoxq 0(%0), %%r8;"
		"  mulxq 40(%0), %%r9, %%rbx;"
		"  adcx %%r13, %%r9;"
		"  adoxq 8(%0), %%r9;"
		"  mulxq 48(%0), %%r10, %%r13;"
		"  adcx %%rbx, %%r10;"
		"  adoxq 16(%0), %%r10;"
		"  mulxq 56(%0), %%r11, %%rax;"
		"  adcx %%r13, %%r11;"
		"  adoxq 24(%0), %%r11;"
		"  adcx %%rcx, %%rax;"
		"  adox %%rcx, %%rax;"
		"  imul %%rdx, %%rax;"

		/* Step 2: Fold the carry back into dst */
		"  add %%rax, %%r8;"
		"  adcx %%rcx, %%r9;"
		"  movq %%r9, 8(%1);"
		"  adcx %%rcx, %%r10;"
		"  movq %%r10, 16(%1);"
		"  adcx %%rcx, %%r11;"
		"  movq %%r11, 24(%1);"

		/* Step 3: Fold the carry bit back in; guaranteed not to carry at this point */
		"  mov $0, %%rax;"
		"  cmovc %%rdx, %%rax;"
		"  add %%rax, %%r8;"
		"  movq %%r8, 0(%1);"
		: "+&r"(f), "+&r"(tmp)
		: "r"(out)
		: "%rax", "%rbx", "%rcx", "%rdx", "%r8", "%r9", "%r10", "%r11",
		  "%r13", "%r14", "%r15", "memory", "cc");
}

static inline void fe64_copy(fe64_t h, const fe64_t f)
{
  for (int i = 0; i < 4; i++)
    h[i] = f[i];
}

static inline void fe64_add(fe64_t h, const fe64_t f, const fe64_t g)
{
  hacl_fadd(h, f, g);
}

static inline void fe64_sub(fe64_t h, const fe64_t f, const fe64_t g)
{
  hacl_fsub(h, f, g);
}

// This arithmetic has no lazy form.
#define fe64_add_lazy fe64_add
#define fe64_sub_lazy fe64_sub

static inline void fe64_mul(fe64_t h, const fe64_t f, const fe64_t g)
{
  uint64_t tmp[8];
  hacl_fmul(h, f, g, tmp);
}

static inline void fe64_sq(fe64_t h, const fe64_t f)
{
  uint64_t tmp[8];
  hacl_fsqr(h, f, tmp);
}

static void fe64_sqn(fe64_t h, const fe64_t f, int n)
{
  fe64_sq(h, f);
  while (--n)
    fe64_sq(h, h);
}

// out = z^(p - 2)
static void fe64_invert(fe64_t out, const fe64_t z)
{
  fe64_t t0, t1, t2, t3;
  fe64_sq(t0, z); fe64_sqn(t1, t0, 2); fe64_mul(t1, z, t1); fe64_mul(t0, t0, t1);
  fe64_sq(t2, t0); fe64_mul(t1, t1, t2);
  fe64_sqn(t2, t1, 5); fe64_mul(t1, t2, t1);
  fe64_sqn(t2, t1, 10); fe64_mul(t2, t2, t1);
  fe64_sqn(t3, t2, 20); fe64_mul(t2, t3, t2);
  fe64_sqn(t2, t2, 10); fe64_mul(t1, t2, t1);
  fe64_sqn(t2, t1, 50); fe64_mul(t2, t2, t1);
  fe64_sqn(t3, t2, 100); fe64_mul(t2, t3, t2);
  fe64_sqn(t2, t2, 50); fe64_mul(t1, t2, t1);
  fe64_sqn(t1, t1, 5); fe64_mul(out, t1, t0);
}

// First 8 bytes of the encoded element.
// The result is wrong only for values in [p, 2^255) and [2p, 2^256).
static inline uint64_t fe64_low64(const fe64_t f)
{
  return f[0] + 19 * (f[3] >> 63);
}

// w = a + b without reduction, for fe64_diff_low64(). Returns the carry.
static inline unsigned fe64_wsum(fe64_t w, const fe64_t a, const fe64_t b)
{
  unsigned long long r0, r1, r2, r3;
  unsigned char carry;
  carry = _addcarry_u64(0, a[0], b[0], &r0);
  carry = _addcarry_u64(carry, a[1], b[1], &r1);
  carry = _addcarry_u64(carry, a[2], b[2], &r2);
  carry = _addcarry_u64(carry, a[3], b[3], &r3);
  w[0] = r0; w[1] = r1; w[2] = r2; w[3] = r3;
  return carry;
}

// First 8 bytes of the encoded l - (w + carry * 2^256). Same exceptions as fe64_low64().
static inline uint64_t fe64_diff_low64(const fe64_t l, const fe64_t w, unsigned carry)
{
  unsigned long long r0, r1, r2, r3;
  unsigned char borrow;
  borrow = _subborrow_u64(0, l[0], w[0], &r0);
  borrow = _subborrow_u64(borrow, l[1], w[1], &r1);
  borrow = _subborrow_u64(borrow, l[2], w[2], &r2);
  borrow = _subborrow_u64(borrow, l[3], w[3], &r3);
  return r0 - 38 * (uint64_t)(borrow + carry) + 19 * (r3 >> 63);
}

// Squares l in place. Returns the first 8 bytes of the encoded l^2 - (w + carry * 2^256).
#define fe64_sq_diff_low64(l, w, carry) (fe64_sq(l, l), fe64_diff_low64(l, w, carry))
