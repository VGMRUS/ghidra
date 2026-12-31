/* Corpus ARM AArch64 (freestanding, sin libc) para el censo de
   pseudo-C: funciones estilo compilador escritas en C y compiladas
   con zig cc -target aarch64-linux-gnu. Ver build_corpus.py. */
typedef unsigned long size_t;
extern long ext_fn(long x);
int ext_counter;
static const int ext_table[8] = {3, 1, 4, 1, 5, 9, 2, 6};
struct S { int a; long b; short c; char d; };
struct P { long a; long b; };

long add3(long a, long b, long c) { return a + b * c; }
int submix(int a, int b) { return a - b * 3; }
long shifts(long x, long n) { return (x << 2) ^ (x >> n); }
unsigned bitmask(unsigned x) { return (x & 0xffu) | ((x >> 8 & 0xffu) << 16); }
int clampi(int x, int lo, int hi) { if (x < lo) return lo; if (x > hi) return hi; return x; }
long signum(long x) { if (x > 0) return 1; if (x < 0) return -1; return 0; }
int sdivf(int a, int b) { return a / b; }
unsigned udivf(unsigned a, unsigned b) { return a / b; }
int sremf(int a, int b) { return a % b; }
unsigned umodf(unsigned a, unsigned b) { return a % b; }
int divconst(int x) { return x / 7; }
long loadfields(const struct S *s) { return s->b + s->a + s->c + s->d; }
void storefields(struct S *s, int v) { s->a = v; s->c = (short)(v + 1); s->d = (char)v; }
long arrsum(const int *p, long n) { long s = 0; for (long i = 0; i < n; i++) s += p[i]; return s; }
long arrmax(const long *p, long n) { long m = p[0]; for (long i = 1; i < n; i++) { long v = p[i]; if (v > m) m = v; } return m; }
void memcpy_fwd(char *d, const char *s, long n) { for (long i = 0; i < n; i++) d[i] = s[i]; }
void memset_fwd(char *d, int v, long n) { for (long i = 0; i < n; i++) d[i] = (char)v; }
long strlen2(const char *s) { long n = 0; while (s[n]) n++; return n; }
long fib(int n) { long a = 0, b = 1; while (n-- > 0) { long t = a + b; a = b; b = t; } return a; }
long collatz_steps(long n) { long s = 0; while (n != 1) { if (n & 1) n = 3 * n + 1; else n /= 2; s++; } return s; }
int switchv(int x) { switch (x) { case 0: return 10; case 1: return 11; case 2: return 12; case 3: return 13; default: return -1; } }
long nested_if(long a, long b, long c) { if (a) { if (b) return c + 1; return c + 2; } return c + 3; }
long early_ret(long a, const long *p) { if (!a) return 0; return *p; }
long absdiff(long a, long b) { return a > b ? a - b : b - a; }
int popcnt(unsigned x) { int c = 0; while (x) { c += (int)(x & 1u); x >>= 1; } return c; }
long clz2(unsigned long x) { return __builtin_clzl(x); }
unsigned bswap32(unsigned x) { return __builtin_bswap32(x); }
float faddf(float a, float b) { return a + b; }
float fmuladdf(float a, float b, float c) { return a * b + c; }
float d2f(double x) { return (float)x; }
float i2f(int x) { return (float)x; }
int f2i(float x) { return (int)x; }
float fsel(float a, float b, float c) { return a < b ? b : c; }
float fsum(const float *p, long n) { float s = 0.0f; for (long i = 0; i < n; i++) s += p[i]; return s; }
int glob_inc(void) { return ++ext_counter; }
int glob_get(void) { return ext_counter + ext_table[3]; }
long call_ext(long x) { return ext_fn(x) + 1; }
long call_fp(long (*f)(long), long x) { return f(x) * 2; }
long tail_wrap(long x) { return ext_fn(x); }
int atomic_add(int *p, int v) { return __atomic_add_fetch(p, v, __ATOMIC_SEQ_CST); }
int atomic_cas(int *p, int *exp, int des) { return __atomic_compare_exchange_n(p, exp, des, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST); }
struct P mkpair(long x) { struct P r; r.a = x; r.b = x + 1; return r; }
long dotp(const int *a, const int *b, long n) { long s = 0; for (long i = 0; i < n; i++) s += (long)a[i] * (long)b[i]; return s; }
const char *strchr2(const char *s, int ch) { while (*s) { if (*s == ch) return s; s++; } return (const char *)0; }
long u16sum(const unsigned short *p, long n) { long s = 0; for (long i = 0; i < n; i++) s += p[i]; return s; }
__attribute__((noinline)) long ext_fn(long x) { return x * 3 + 1; }
long _start(long a) { return add3(a, a, a); }
