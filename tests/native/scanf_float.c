/* Regression for Raijin451's #94 report. Build for arm64 and run through the A2X host.
   scanf destinations are pointers even when the conversion reads a floating-point value. */
#include <stdio.h>
#include <string.h>

static int failed;
static void check(const char *name, int ok) {
    printf("%s %s\n", ok ? "ok" : "FAIL", name);
    failed += !ok;
}

int main(void) {
    int a = 0, b = 0, count = 0;
    float f = 0;
    double d = 0;
    char word[16] = "", line[64];
    setvbuf(stdout, NULL, _IONBF, 0);
    check("sscanf float", sscanf("1.5", "%f", &f) == 1 && f == 1.5f);
    check("mixed destinations", sscanf("7 2.5 3.5", "%d %f %lf", &a, &f, &d) == 3
          && a == 7 && f == 2.5f && d == 3.5);
    check("suppression", sscanf("1 2.5 3", "%*d %f %d", &f, &a) == 2 && f == 2.5f && a == 3);
    check("scanset", sscanf("ab] 9", "%[^]x]] %d", word, &a) == 2 && !strcmp(word, "ab") && a == 9);
    check("percent and count", sscanf("%8", "%%%d%n", &a, &count) == 1 && a == 8 && count == 2);
    check("suppressed only", sscanf("2.5", "%*f") == 0);
    check("numbered destinations", sscanf("2.5 9", "%2$f %1$d", &a, &f) == 2 && a == 9 && f == 2.5f);
    int v[10] = {0};
    check("stack destinations", sscanf("1 2 3 4 5 6 7 8 9 10", "%d%d%d%d%d%d%d%d%d%d",
          v, v+1, v+2, v+3, v+4, v+5, v+6, v+7, v+8, v+9) == 10 && v[0] == 1 && v[9] == 10);
    FILE *t = tmpfile();
    if (!t) { check("tmpfile", 0); return failed; }
    fputs("7 2.5 abc\n1.25\n", t);
    rewind(t);
    check("fscanf", fscanf(t, "%d %f %15s", &a, &f, word) == 3 && a == 7 && f == 2.5f && !strcmp(word, "abc"));
    check("file remains valid", fgets(line, sizeof line, t) && fgets(line, sizeof line, t) && !strcmp(line, "1.25\n"));
    fclose(t);
    check("scanf", scanf("%f", &f) == 1 && f == 4.5f);
    snprintf(line, sizeof line, "%.2f %d %*d", 1.5, 3, 4, 7);
    check("printf remains unchanged", !strcmp(line, "1.50 3    7"));
    printf("failed=%d\n", failed);
    return failed != 0;
}
