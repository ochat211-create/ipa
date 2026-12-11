// language: C, file: vm_license_harness.c
//
// Offline harness for the entitlement program. Reads one case per line:
//
//     <jws>|<device_key_hash>|<build>|<nonce>|<now_unix>
//
// and prints the verdict the VM returned. Compiled and driven by
// Tests/check_vm_license.py, which signs the grants with a scratch key so the
// real signing key never has to exist anywhere outside AuroraManager.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../ThreeOneOSSix/Protection/Guard/ZGLicense.h"
#include "../ThreeOneOSSix/Protection/Guard/ZGVM.h"

int main(void) {
    if (!zg_license_install()) {
        printf("LOAD_FAILED\n");
        return 2;
    }
    printf("LOADED insns=%zu\n", zg_license_program_size() / 8u);

    char line[16384];
    while (fgets(line, sizeof(line), stdin)) {
        size_t length = strlen(line);
        while (length && (line[length - 1] == '\n' || line[length - 1] == '\r')) {
            line[--length] = '\0';
        }
        if (length == 0) continue;

        char *fields[5] = {0};
        int count = 0;
        char *cursor = line;
        for (; count < 5; count++) {
            fields[count] = cursor;
            char *bar = strchr(cursor, '|');
            if (!bar) { count++; break; }
            *bar = '\0';
            cursor = bar + 1;
        }
        if (count < 5) { printf("BAD_CASE\n"); continue; }

        int32_t verdict = zg_license_evaluate(fields[0], fields[1], fields[2],
                                              fields[3], atoll(fields[4]));
        printf("%d\n", verdict);
    }
    return 0;
}
