#import "appledb.h"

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
                                          if (requestError || !http || http.statusCode < 200 || http.statusCode >= 300) {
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

NSString* AppleDBFirmwareURL(NSString* os, NSString* build, NSString* machine, BOOL* isOTA) {
    NSString* name = [NSString stringWithFormat:@"%@;%@.json", os, build];
    NSURL* url = [NSURL URLWithString:[@"https://api.appledb.dev/ios/" stringByAppendingString:name]];
    NSError* error = nil;
    NSData* data = Fetch(url, &error);
    NSDictionary* firmware = data ? [NSJSONSerialization JSONObjectWithData:data options:0 error:&error] : nil;
    if (![firmware isKindOfClass:NSDictionary.class]) return nil;

    NSSet<NSString*>* blockedHosts = [NSSet setWithArray:@[
        @"adcdownload.apple.com",
        @"download.developer.apple.com",
        @"developer.apple.com",
    ]];
    for (NSDictionary* source in firmware[@"sources"]) {
        NSString* type = source[@"type"];
        if (![source[@"deviceMap"] containsObject:machine] || (![@"ipsw" isEqualToString:type] && ![@"ota" isEqualToString:type]) || ([@"ota" isEqualToString:type] && source[@"prerequisiteBuild"])) {
            continue;
        }
        for (NSDictionary* link in source[@"links"]) {
            NSURL* candidate = [NSURL URLWithString:link[@"url"]];
            if (candidate && [link[@"active"] boolValue] && ![blockedHosts containsObject:candidate.host]) {
                if (isOTA) *isOTA = [@"ota" isEqualToString:type];
                return candidate.absoluteString;
            }
        }
    }
    return nil;
}
