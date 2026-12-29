/* Helpers de librería para enlazar el corpus ARM32 freestanding sin libc.
   Nunca se ejecutan: solo existen para que el enlace resuelva. */
long __aeabi_idiv(long a, long b) { return a / b; }
unsigned __aeabi_uidiv(unsigned a, unsigned b) { return a / b; }
long long __aeabi_ldivmod(long long a, long long b, long long *r) { *r = a % b; return a / b; }
unsigned long long __aeabi_uldivmod(unsigned long long a, unsigned long long b, unsigned long long *r) { *r = a % b; return a / b; }
int __clzsi2(unsigned x) { int n = 0; while (!(x & 0x80000000u)) { n++; x <<= 1; } return n; }
int __clzdi2(unsigned long long x) { int n = 0; while (!(x & 0x8000000000000000ULL)) { n++; x <<= 1; } return n; }
int __ctzsi2(unsigned x) { int n = 0; while (!(x & 1u)) { n++; x >>= 1; } return n; }
int __ctzdi2(unsigned long long x) { int n = 0; while (!(x & 1ULL)) { n++; x >>= 1; } return n; }
unsigned __aeabi_popcount(unsigned x) { unsigned n = 0; while (x) { n += x & 1u; x >>= 1; } return n; }
float __aeabi_fadd(float a, float b) { return a + b; }
float __aeabi_fsub(float a, float b) { return a - b; }
float __aeabi_fmul(float a, float b) { return a * b; }
float __aeabi_fdiv(float a, float b) { return a / b; }
double __aeabi_dadd(double a, double b) { return a + b; }
double __aeabi_dsub(double a, double b) { return a - b; }
double __aeabi_dmul(double a, double b) { return a * b; }
double __aeabi_ddiv(double a, double b) { return a / b; }
int __aeabi_fcmpgt(float a, float b) { return a > b; }
int __aeabi_dcmpgt(double a, double b) { return a > b; }
long __aeabi_idivmod(long a, long b, long *r) { *r = a % b; return a / b; }
unsigned __aeabi_uidivmod(unsigned a, unsigned b, unsigned *r) { *r = a % b; return a / b; }
