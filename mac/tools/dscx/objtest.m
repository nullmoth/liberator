#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#include <dlfcn.h>
int main(int argc, char **argv) {
  @autoreleasepool {
    void *h = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (!h) { printf("DLOPEN FAIL: %s\n", dlerror()); return 1; }
    printf("LOADED\n");
    unsigned n = 0; const char *img = class_getImageName(nil);
    Dl_info di; const char **names = NULL;
    // the image's own registered name (dyld may canonicalise the path)
    const char **imgs = objc_copyImageNames(&n); const char *mine = NULL;
    for (unsigned i = 0; i < n; i++) if (strstr(imgs[i], strrchr(argv[1], '/') + 1)) mine = imgs[i];
    if (!mine) { printf("OBJC: image not registered\n"); return 2; }
    unsigned nc = 0; const char **cls = objc_copyClassNamesForImage(mine, &nc);
    unsigned total = 0, protos = 0;
    for (unsigned i = 0; i < nc; i++) {
      Class c = objc_getClass(cls[i]); unsigned m = 0, cm = 0, p = 0;
      Method *ml = class_copyMethodList(c, &m); free(ml);
      Method *cml = class_copyMethodList(object_getClass(c), &cm); free(cml);
      Protocol * __unsafe_unretained *pl = class_copyProtocolList(c, &p); free(pl);
      total += m + cm; protos += p;
      if (getenv("DSCX_LIST")) {
        Method *a1 = class_copyMethodList(c, &m); for (unsigned k = 0; k < m; k++) printf("M %s -%s\n", cls[i], sel_getName(method_getName(a1[k]))); free(a1);
        Method *a2 = class_copyMethodList(object_getClass(c), &cm); for (unsigned k = 0; k < cm; k++) printf("M %s +%s\n", cls[i], sel_getName(method_getName(a2[k]))); free(a2);
      }
      if (i < 3) printf("  %s: %u methods, %u class methods, %u protocols, superclass %s\n", cls[i], m, cm, p, class_getName(class_getSuperclass(c)));
    }
    printf("OBJC: %u classes, %u methods, %u protocol conformances\n", nc, total, protos);
  }
  return 0;
}
