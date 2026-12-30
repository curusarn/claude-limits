//go:build darwin && cgo

package main

/*
#cgo LDFLAGS: -framework Security -framework CoreFoundation
#cgo CFLAGS: -Wno-deprecated-declarations
#include <Security/Security.h>
#include <CoreFoundation/CoreFoundation.h>
#include <stdlib.h>
#include <string.h>

enum { HF_SILENT = 0, HF_NONE = 1, HF_LOCKED = 2, HF_UNTRUSTED = 3, HF_UNKNOWN = 4 };

static int unlocked(SecKeychainRef kc) {
	SecKeychainStatus s = 0;
	return SecKeychainGetStatus(kc, &s) == errSecSuccess && (s & kSecUnlockStateStatus);
}

static int nibble(UniChar c) {
	if (c >= '0' && c <= '9') return c - '0';
	if (c >= 'a' && c <= 'f') return c - 'a' + 10;
	if (c >= 'A' && c <= 'F') return c - 'A' + 10;
	return -1;
}

// The partition list is a property list, hex-encoded in the entry's description.
static int allowsAppleTools(CFStringRef hex) {
	int ok = 0;
	CFIndex n = hex ? CFStringGetLength(hex) : 0;
	CFMutableDataRef d = CFDataCreateMutable(NULL, 0);
	for (CFIndex i = 0; i + 1 < n; i += 2) {
		int a = nibble(CFStringGetCharacterAtIndex(hex, i)), b = nibble(CFStringGetCharacterAtIndex(hex, i + 1));
		if (a < 0 || b < 0) { CFRelease(d); return 0; }
		UInt8 v = (UInt8)(a << 4 | b);
		CFDataAppendBytes(d, &v, 1);
	}
	CFPropertyListRef p = CFPropertyListCreateWithData(NULL, d, kCFPropertyListImmutable, NULL, NULL);
	CFRelease(d);
	if (!p) return 0;
	if (CFGetTypeID(p) == CFDictionaryGetTypeID()) {
		CFTypeRef l = CFDictionaryGetValue(p, CFSTR("Partitions"));
		if (l && CFGetTypeID(l) == CFArrayGetTypeID())
			ok = CFArrayContainsValue(l, CFRangeMake(0, CFArrayGetCount(l)), CFSTR("apple-tool:"));
	}
	CFRelease(p);
	return ok;
}

// Whether /usr/bin/security may read the item without macOS asking. An item of
// the login keychain also has a partition list, which must name Apple's tools;
// one in an older keychain file has none, and nothing more is asked of it.
static int trustsSecurity(SecKeychainItemRef item) {
	SecAccessRef access = NULL;
	CFArrayRef acls = NULL;
	int reads = 0, partition = 1, known = 1;
	if (SecKeychainItemCopyAccess(item, &access) != errSecSuccess) return 0;
	if (SecAccessCopyACLList(access, &acls) != errSecSuccess) { CFRelease(access); return 0; }
	for (CFIndex i = 0; i < CFArrayGetCount(acls); i++) {
		SecACLRef acl = (SecACLRef)CFArrayGetValueAtIndex(acls, i);
		CFArrayRef auths = SecACLCopyAuthorizations(acl), apps = NULL;
		CFStringRef desc = NULL;
		SecKeychainPromptSelector sel = 0;
		if (!auths || SecACLCopyContents(acl, &apps, &desc, &sel) != errSecSuccess) known = 0;
		else {
			CFRange all = CFRangeMake(0, CFArrayGetCount(auths));
			if (CFArrayContainsValue(auths, all, kSecACLAuthorizationPartitionID) && !allowsAppleTools(desc)) partition = 0;
			if ((CFArrayContainsValue(auths, all, kSecACLAuthorizationDecrypt) || CFArrayContainsValue(auths, all, kSecACLAuthorizationAny))
				&& !(sel & kSecKeychainPromptRequirePassphase)) {
				if (!apps) reads = 1; // any program
				for (CFIndex j = 0; apps && j < CFArrayGetCount(apps); j++) {
					CFDataRef path = NULL;
					static const char tool[] = "/usr/bin/security";
					if (SecTrustedApplicationCopyData((SecTrustedApplicationRef)CFArrayGetValueAtIndex(apps, j), &path) == errSecSuccess && path) {
						CFIndex n = CFDataGetLength(path);
						if (n >= (CFIndex)strlen(tool) && strnlen((const char *)CFDataGetBytePtr(path), n) == strlen(tool)
							&& !memcmp(CFDataGetBytePtr(path), tool, strlen(tool))) reads = 1;
						CFRelease(path);
					}
				}
			}
		}
		if (auths) CFRelease(auths);
		if (apps) CFRelease(apps);
		if (desc) CFRelease(desc);
	}
	CFRelease(acls);
	CFRelease(access);
	return known && reads && partition;
}

// What a `security` call on this item would meet. acct NULL: any account, so
// every item of the service must be silent. path NULL: the usual keychains.
// Reads attributes and access lists only, never a value, and never asks.
static int hfWouldAsk(const char *svc, const char *acct, const char *path, int write) {
	CFArrayRef search = NULL, found = NULL;
	SecKeychainRef kc = NULL;
	if (SecKeychainSetUserInteractionAllowed(false) != errSecSuccess) return HF_UNKNOWN;
	if (path) {
		if (SecKeychainOpen(path, &kc) != errSecSuccess) return HF_UNKNOWN;
		search = CFArrayCreate(NULL, (const void **)&kc, 1, &kCFTypeArrayCallBacks);
	} else if (SecKeychainCopySearchList(&search) != errSecSuccess) return HF_UNKNOWN;

	CFMutableDictionaryRef q = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	CFStringRef s = CFStringCreateWithCString(NULL, svc, kCFStringEncodingUTF8);
	CFStringRef a = acct ? CFStringCreateWithCString(NULL, acct, kCFStringEncodingUTF8) : NULL;
	int out = HF_UNKNOWN;
	if (s && (a || !acct)) {
		CFDictionarySetValue(q, kSecClass, kSecClassGenericPassword);
		CFDictionarySetValue(q, kSecAttrService, s);
		if (a) CFDictionarySetValue(q, kSecAttrAccount, a);
		CFDictionarySetValue(q, kSecMatchSearchList, search);
		CFDictionarySetValue(q, kSecMatchLimit, kSecMatchLimitAll);
		CFDictionarySetValue(q, kSecReturnRef, kCFBooleanTrue);
		OSStatus st = SecItemCopyMatching(q, (CFTypeRef *)&found);
		if (st == errSecItemNotFound) {
			out = HF_NONE;
			if (write) { // a new item goes into the default keychain
				SecKeychainRef def = NULL;
				if (path) out = unlocked(kc) ? HF_NONE : HF_LOCKED;
				else if (SecKeychainCopyDefault(&def) == errSecSuccess) { out = unlocked(def) ? HF_NONE : HF_LOCKED; CFRelease(def); }
				else out = HF_UNKNOWN;
			}
		} else if (st == errSecSuccess && found) {
			out = HF_SILENT;
			for (CFIndex i = 0; out == HF_SILENT && i < CFArrayGetCount(found); i++) {
				SecKeychainItemRef item = (SecKeychainItemRef)CFArrayGetValueAtIndex(found, i);
				SecKeychainRef in = NULL;
				if (SecKeychainItemCopyKeychain(item, &in) != errSecSuccess) { out = HF_UNKNOWN; break; }
				if (!unlocked(in)) out = HF_LOCKED;
				else if (!trustsSecurity(item)) out = HF_UNTRUSTED;
				CFRelease(in);
			}
		}
	}
	if (found) CFRelease(found);
	if (a) CFRelease(a);
	if (s) CFRelease(s);
	CFRelease(q);
	if (search) CFRelease(search);
	if (kc) CFRelease(kc);
	return out;
}
*/
import "C"

import (
	"errors"
	"fmt"
	"unsafe"
)

// keychainWouldAsk says why macOS would put its password dialog up for a
// `security` call on this item (nil: it wouldn't). `security` has no option to
// fail instead of asking, so every call is checked here first.
func keychainWouldAsk(svc, acct string, write bool) error {
	s := C.CString(svc)
	defer C.free(unsafe.Pointer(s))
	var a, p *C.char
	if acct != "" {
		a = C.CString(acct)
		defer C.free(unsafe.Pointer(a))
	}
	if testKeychain != "" {
		p = C.CString(testKeychain)
		defer C.free(unsafe.Pointer(p))
	}
	w := C.int(0)
	if write {
		w = 1
	}
	switch C.hfWouldAsk(s, a, p, w) {
	case C.HF_SILENT, C.HF_NONE:
		return nil
	case C.HF_LOCKED:
		return errors.New("the keychain is locked - unlock it with `security unlock-keychain`, then try again")
	case C.HF_UNTRUSTED:
		if acct == "" { // any of the service's items: no one command names it
			return fmt.Errorf("macOS would ask for your password before letting `security` read one of the keychain items named %q", svc)
		}
		return fmt.Errorf("macOS would ask for your password before letting `security` read keychain item %q (account %q) - to allow it, run `security find-generic-password -s %q -a %q -w >/dev/null` and choose Always Allow", svc, acct, svc, acct)
	}
	return fmt.Errorf("couldn't tell whether macOS would ask for your password to read keychain item %q", svc)
}
