// A program of its own for apps/agent/src/macKeychain.test.ts: who may use a key in a keychain, and may I? With Apple's own names for
// everything, and without ever asking anybody on the screen.
//   outsider names <keychain> | make|sign|who <keychain> <label of the key>
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#include <stdio.h>
#include <string.h>

static const int mark __attribute__((used)) = MARK; // two programs that differ

static const char *text(CFStringRef s) {
  static char b[8][1024];
  static int i;
  i = (i + 1) % 8;
  if (!s || !CFStringGetCString(s, b[i], sizeof b[i], kCFStringEncodingUTF8)) return "?";
  return b[i];
}
static CFMutableDictionaryRef dict(void) {
  return CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
}
static int fail(const char *what, CFErrorRef e, OSStatus s) {
  printf("%s %ld %s\n", what, e ? (long)CFErrorGetCode(e) : (long)s, e ? text(CFErrorCopyDescription(e)) : "");
  return 1;
}
static void who(SecAccessRef access, const char *name, CFTypeRef right) {
  CFArrayRef lists = SecAccessCopyMatchingACLList(access, right);
  for (CFIndex i = 0; lists && i < CFArrayGetCount(lists); i++) {
    CFArrayRef apps = NULL;
    CFStringRef about = NULL;
    SecKeychainPromptSelector prompt = 0;
    if (SecACLCopyContents((SecACLRef)CFArrayGetValueAtIndex(lists, i), &apps, &about, &prompt)) continue;
    printf("%s:", name);
    if (!apps) printf(" (everybody)");
    else if (!CFArrayGetCount(apps)) printf(" (nobody)");
    for (CFIndex k = 0; apps && k < CFArrayGetCount(apps); k++) {
      CFDataRef path = NULL;
      if (!SecTrustedApplicationCopyData((SecTrustedApplicationRef)CFArrayGetValueAtIndex(apps, k), &path) && path)
        printf(" %.*s", (int)strnlen((const char *)CFDataGetBytePtr(path), CFDataGetLength(path)), CFDataGetBytePtr(path));
    }
    printf("\n");
  }
}

int main(int argc, char **argv) {
  if (argc > 1 && !strcmp(argv[1], "names")) {
    printf("access=%s extractable=%s permanent=%s keychain=%s label=%s\n", text(kSecAttrAccess), text(kSecAttrIsExtractable),
           text(kSecAttrIsPermanent), text(kSecUseKeychain), text(kSecAttrLabel));
    return 0;
  }
  if (argc != 4) return 2;
  SecKeychainRef keychain = NULL;
  OSStatus s = SecKeychainSetUserInteractionAllowed(false);
  if (s || (s = SecKeychainOpen(argv[2], &keychain))) return fail("open", NULL, s);
  CFStringRef label = CFStringCreateWithCString(NULL, argv[3], kCFStringEncodingUTF8);
  CFErrorRef e = NULL;
  if (!strcmp(argv[1], "make")) {
    int bits = 256;
    CFMutableDictionaryRef all = dict(), mine = dict();
    CFDictionarySetValue(mine, kSecAttrIsPermanent, kCFBooleanTrue);
    CFDictionarySetValue(mine, kSecAttrLabel, label);
    CFDictionarySetValue(all, kSecAttrKeyType, kSecAttrKeyTypeECSECPrimeRandom);
    CFDictionarySetValue(all, kSecAttrKeySizeInBits, CFNumberCreate(NULL, kCFNumberIntType, &bits));
    CFDictionarySetValue(all, kSecUseKeychain, keychain);
    CFDictionarySetValue(all, kSecPrivateKeyAttrs, mine);
    if (!SecKeyCreateRandomKey(all, &e)) return fail("not made", e, 0);
    printf("made\n");
    return 0;
  }
  CFMutableDictionaryRef q = dict();
  CFTypeRef key = NULL;
  const void *in[] = {keychain};
  CFDictionarySetValue(q, kSecClass, kSecClassKey);
  CFDictionarySetValue(q, kSecAttrKeyClass, kSecAttrKeyClassPrivate);
  CFDictionarySetValue(q, kSecAttrLabel, label);
  CFDictionarySetValue(q, kSecMatchSearchList, CFArrayCreate(NULL, in, 1, &kCFTypeArrayCallBacks));
  CFDictionarySetValue(q, kSecReturnRef, kCFBooleanTrue);
  if ((s = SecItemCopyMatching(q, &key)) || !key) return fail("no such key", NULL, s);
  if (!strcmp(argv[1], "who")) {
    SecAccessRef access = NULL;
    if ((s = SecKeychainItemCopyAccess((SecKeychainItemRef)key, &access))) return fail("no list", NULL, s);
    who(access, "sign", kSecACLAuthorizationSign);
    who(access, "decrypt", kSecACLAuthorizationDecrypt);
    who(access, "export", kSecACLAuthorizationExportClear);
    return 0;
  }
  CFDataRef data = CFDataCreate(NULL, (const UInt8 *)"hello", 5);
  if (!SecKeyCreateSignature((SecKeyRef)key, kSecKeyAlgorithmECDSASignatureMessageX962SHA256, data, &e)) return fail("refused", e, 0);
  printf("signed\n");
  return 0;
}
