// SDB-CGEN V2.4.8
#include <ctype.h>
#include <stdio.h>
#include <string.h>

struct kv { const char *name; const char *value; };
static const struct kv kvs[] = {
// gcc -DMAIN=1 cc_nanomips_32.c ; ./a.out > cc_nanomips_32.h
	{"cc.p32.arg0", "a0"},
	{"cc.p32.arg1", "a1"},
	{"cc.p32.arg2", "a2"},
	{"cc.p32.arg3", "a3"},
	{"cc.p32.arg4", "a4"},
	{"cc.p32.arg5", "a5"},
	{"cc.p32.arg6", "a6"},
	{"cc.p32.arg7", "a7"},
	{"cc.p32.argn", "stack"},
	{"cc.p32.clobber", "at,t4,t5,a0,a1,a2,a3,a4,a5,a6,a7,t0,t1,t2,t3,t8,t9,ra"},
	{"cc.p32.preserve", "s0,s1,s2,s3,s4,s5,s6,s7,gp,sp,fp"},
	{"cc.p32.ret0", "a0"},
	{"cc.p32.ret1", "a1"},
	{"default.cc", "p32"},
	{"p32", "cc"},
  {NULL, NULL}
};
typedef int (*GperfForeachCallback)(void *user, const char *k, const char *v);
int gperf_cc_nanomips_32_foreach(GperfForeachCallback cb, void *user) {
  int i = 0; while (kvs[i].name) {
  cb (user, kvs[i].name, kvs[i].value);
  i++;}
  return 0;
}
const char *gperf_cc_nanomips_32_get(const char *s) {
  int i = 0; while (kvs[i].name) {
  if (!strcmp (s, kvs[i].name)) return kvs[i].value;
  i++;}
  return NULL;
}
#define sdb_hash_c_cc_nanomips_32(x,y) gperf_cc_nanomips_32_hash(x)
const unsigned int gperf_cc_nanomips_32_hash(const char *s) {
  int sum = strlen (s);
  while (*s) { sum += *s; s++; }
  return sum;
}
struct {const char *name;void *get;void *hash;void *foreach;} gperf_cc_nanomips_32 = {
  .name = "cc-nanomips-32",
  .get = &gperf_cc_nanomips_32_get,
  .hash = &gperf_cc_nanomips_32_hash,
  .foreach = &gperf_cc_nanomips_32_foreach
};

#if MAIN
int main () {
	const char *s = ((char*(*)(char*))gperf_cc_nanomips_32.get)("foo");
	printf ("%s\n", s);
}
#endif
