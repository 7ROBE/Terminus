#import "grabkernel.h"

#import "partial.h"

static bool Fail(NSString* message) {
    NSLog(@"kernelcache download failed: %@", message);
    return false;
}

static NSData* Fetch(NSURL* url, NSError** error) {
    NSURLSessionConfiguration* configuration = NSURLSessionConfiguration.ephemeralSessionConfiguration;
    configuration.timeoutIntervalForRequest = 30;
    configuration.timeoutIntervalForResource = 90;
    NSURLSession* session = [NSURLSession sessionWithConfiguration:configuration];
    dispatch_semaphore_t done = dispatch_semaphore_create(0);
    __block NSData* result = nil;
    __block NSError* failure = nil;
    NSURLSessionDataTask* task = [session dataTaskWithURL:url
                                        completionHandler:^(NSData* data, NSURLResponse* response, NSError* requestError) {
                                          NSHTTPURLResponse* http = [response isKindOfClass:NSHTTPURLResponse.class] ? (NSHTTPURLResponse*)response : nil;
                                          if (requestError || http.statusCode < 200 || http.statusCode >= 300) {
                                              failure = requestError ?: [NSError errorWithDomain:NSURLErrorDomain code:NSURLErrorBadServerResponse userInfo:nil];
                                          } else {
                                              result = data;
                                          }
                                          dispatch_semaphore_signal(done);
                                        }];
    [task resume];
    if (dispatch_semaphore_wait(done, dispatch_time(DISPATCH_TIME_NOW, 95 * NSEC_PER_SEC))) {
        [task cancel];
        failure = [NSError errorWithDomain:NSURLErrorDomain code:NSURLErrorTimedOut userInfo:nil];
        result = nil;
    }
    [session finishTasksAndInvalidate];
    if (error) *error = failure;
    return result;
}

static NSURL* FirmwareURL(NSString* build, NSString* machine, NSError** error) {
    NSString* endpoint = [NSString stringWithFormat:@"https://api.ipsw.me/v4/device/%@?type=ipsw", machine];
    NSData* data = Fetch([NSURL URLWithString:endpoint], error);
    NSDictionary* response = data ? [NSJSONSerialization JSONObjectWithData:data options:0 error:error] : nil;
    for (NSDictionary* firmware in response[@"firmwares"]) {
        if (![firmware[@"buildid"] isEqualToString:build]) continue;
        NSURL* url = [NSURL URLWithString:firmware[@"url"]];
        BOOL appleHost = [url.host isEqualToString:@"apple.com"] || [url.host hasSuffix:@".apple.com"] || [url.host isEqualToString:@"cdn-apple.com"] || [url.host hasSuffix:@".cdn-apple.com"];
        if ([url.scheme isEqualToString:@"https"] && appleHost) return url;
    }
    return nil;
}

bool grab_kernelcache_for(NSString* build, NSString* machine, NSString* board, NSString* outputPath) {
    if (!build.length || !machine.length || !board.length || !outputPath.length) {
        return Fail(@"missing input");
    }

    NSError* error = nil;
    NSURL* firmware = FirmwareURL(build, machine, &error);
    if (!firmware) return Fail(error.localizedDescription ?: @"ipsw.me has no exact firmware URL");
    Partial* archive = [Partial partialZipWithURL:firmware error:&error];
    if (!archive) return Fail(error.localizedDescription ?: @"ZIP open failed");

    NSData* manifestData = [archive getFileForPath:@"BuildManifest.plist" error:&error];
    NSDictionary* manifest = manifestData ? [NSPropertyListSerialization propertyListWithData:manifestData options:0 format:NULL error:&error] : nil;
    if (![manifest isKindOfClass:NSDictionary.class]) {
        return Fail(error.localizedDescription ?: @"invalid BuildManifest");
    }

    NSString* kernelPath = nil;
    for (NSDictionary* identity in manifest[@"BuildIdentities"]) {
        NSDictionary* info = identity[@"Info"];
        if ([info[@"Variant"] hasPrefix:@"Research"] || ![info[@"DeviceClass"] isEqualToString:board.lowercaseString]) {
            continue;
        }
        kernelPath = identity[@"Manifest"][@"KernelCache"][@"Info"][@"Path"];
        if (kernelPath.length) break;
    }
    if (!kernelPath.length) return Fail(@"board is absent from BuildManifest");

    NSData* kernel = [archive getFileForPath:kernelPath error:&error];
    if (!kernel) return Fail(error.localizedDescription ?: @"ZIP read failed");

    NSFileManager* files = NSFileManager.defaultManager;
    NSString* directory = outputPath.stringByDeletingLastPathComponent;
    if (![files createDirectoryAtPath:directory withIntermediateDirectories:YES attributes:nil error:&error] || ![kernel writeToFile:outputPath options:NSDataWritingAtomic error:&error]) {
        return Fail(error.localizedDescription ?: @"file write failed");
    }
    return true;
}
