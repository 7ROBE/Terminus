#import "grabkernel.h"

#import "appledb.h"
#import "partial.h"

static bool Fail(NSString *message)
{
    NSLog(@"kernelcache download failed: %@", message);
    return false;
}

bool grab_kernelcache_for(NSString *os, NSString *build,
                          NSString *machine, NSString *board,
                          NSString *outputPath)
{
    if (!os.length || !build.length || !machine.length || !board.length ||
        !outputPath.length) {
        return Fail(@"missing input");
    }

    BOOL isOTA = NO;
    NSString *firmware = AppleDBFirmwareURL(os, build, machine, &isOTA);
    if (!firmware.length) return Fail(@"AppleDB has no active firmware URL");

    NSError *error = nil;
    Partial *archive = [Partial partialZipWithURL:
        [NSURL URLWithString:firmware] error:&error];
    if (!archive) return Fail(error.localizedDescription ?: @"ZIP open failed");

    NSString *prefix = isOTA ? @"AssetData/boot" : @"";
    NSString *manifestPath =
        [prefix stringByAppendingPathComponent:@"BuildManifest.plist"];
    NSData *manifestData = [archive getFileForPath:manifestPath error:&error];
    NSDictionary *manifest = manifestData ?
        [NSPropertyListSerialization propertyListWithData:manifestData
            options:0 format:NULL error:&error] : nil;
    if (![manifest isKindOfClass:NSDictionary.class]) {
        return Fail(error.localizedDescription ?: @"invalid BuildManifest");
    }

    NSString *kernelPath = nil;
    for (NSDictionary *identity in manifest[@"BuildIdentities"]) {
        NSDictionary *info = identity[@"Info"];
        if ([info[@"Variant"] hasPrefix:@"Research"] ||
            ![info[@"DeviceClass"] isEqualToString:board.lowercaseString]) {
            continue;
        }
        kernelPath = identity[@"Manifest"][@"KernelCache"][@"Info"][@"Path"];
        if (kernelPath.length) break;
    }
    if (!kernelPath.length) return Fail(@"board is absent from BuildManifest");

    NSData *kernel = [archive getFileForPath:
        [prefix stringByAppendingPathComponent:kernelPath] error:&error];
    if (!kernel) return Fail(error.localizedDescription ?: @"ZIP read failed");

    NSFileManager *files = NSFileManager.defaultManager;
    NSString *directory = outputPath.stringByDeletingLastPathComponent;
    if (![files createDirectoryAtPath:directory
          withIntermediateDirectories:YES attributes:nil error:&error] ||
        ![kernel writeToFile:outputPath
                      options:NSDataWritingAtomic error:&error]) {
        return Fail(error.localizedDescription ?: @"file write failed");
    }
    return true;
}
