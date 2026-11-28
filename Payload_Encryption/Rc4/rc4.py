import sys

def rc4(data, key):
    keylen = len(key)
    s = list(range(256))
    j = 0
    for i in range(256):
        j = (j + s[i] + key[i % keylen]) % 256
        s[i], s[j] = s[j], s[i]

    i = 0
    j = 0
    output = bytearray()
    for n in range(len(data)):
        i = (i + 1) % 256
        j = (j + s[i]) % 256
        s[i], s[j] = s[j], s[i]
        output.append(data[n] ^ s[(s[i] + s[j]) % 256])

    return output


if __name__ == "__main__":
    if len(sys.argv) != 3:
        print(f"Usage: python {sys.argv[0]} <key> <input_file>")
        sys.exit(1)

    key = sys.argv[1]
    filename = sys.argv[2]

    with open(filename, "rb") as f:
        data = f.read()

    print(f"[*] Read {len(data)} bytes from {filename}")
    print(f"[*] RC4 key: {key}")

    encrypted = rc4(data, key.encode())

    hex_output = "".join(f"\\x{byte:02x}" for byte in encrypted)
    print(f"\nunsigned char payload[] = \"{hex_output}\";")
    print(f"unsigned char key[] = \"{key}\";")
