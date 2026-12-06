//
//  p12_password_check.hpp
//  feather
//
//  Created by HAHALOSAH on 8/6/24.
//

#import <Foundation/Foundation.h>

#ifdef __cplusplus
extern "C" {
#endif
bool p12_password_check(NSString *file, NSString *pass);
/// Zag Store's PKCS#12 acceptance policy (zag_pkcs12.h). Returns the signing
/// certificate (DER) or nil with a failure code; family is a privacy-safe
/// algorithm summary either way. The password is UTF-8 bytes, possibly empty.
NSData *ZagPKCS12Inspect(NSData *archive, NSData *password, NSString **failure, NSString **family);
void password_check_fix_WHAT_THE_FUCK(NSString *path);
void password_check_fix_WHAT_THE_FUCK_free(NSString *path);
#ifdef __cplusplus
}
#endif
