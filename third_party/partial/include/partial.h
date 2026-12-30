#ifndef TERMINUS_PARTIAL_H
#define TERMINUS_PARTIAL_H

#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

@interface Partial : NSObject
+ (nullable instancetype)partialZipWithURL:(NSURL *)url
                                     error:(NSError **)error;
- (nullable NSData *)getFileForPath:(NSString *)path
                              error:(NSError **)error;
@end

NS_ASSUME_NONNULL_END

#endif
