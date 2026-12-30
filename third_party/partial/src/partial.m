#import "partial.h"

#import <zlib.h>

static NSString *const ZipErrorDomain = @"com.0xjohnny.partial";
static const uint64_t ZipMaxEntryBytes = 512ULL << 20;

// ZIP records store byte offsets and sizes from the start of the remote
// archive. The server owns these values. The parser copies each fixed record
// and validates its complete variable-length range before using it.
#define ZIP_PACKED __attribute__((packed))

typedef struct ZIP_PACKED {
    uint32_t signature;
    uint16_t disk;
    uint16_t directoryDisk;
    uint16_t diskRecords;
    uint16_t records;
    uint32_t directorySize;
    uint32_t directoryOffset;
    uint16_t commentLength;
} ZipEnd;

typedef struct ZIP_PACKED {
    uint32_t signature;
    uint32_t directoryDisk;
    uint64_t endOffset;
    uint32_t diskCount;
} Zip64Locator;

typedef struct ZIP_PACKED {
    uint32_t signature;
    uint64_t recordSize;
    uint16_t madeBy;
    uint16_t needed;
    uint32_t disk;
    uint32_t directoryDisk;
    uint64_t diskRecords;
    uint64_t records;
    uint64_t directorySize;
    uint64_t directoryOffset;
} Zip64End;

typedef struct ZIP_PACKED {
    uint32_t signature;
    uint16_t madeBy;
    uint16_t needed;
    uint16_t flags;
    uint16_t method;
    uint16_t time;
    uint16_t date;
    uint32_t crc;
    uint32_t compressedSize;
    uint32_t uncompressedSize;
    uint16_t nameLength;
    uint16_t extraLength;
    uint16_t commentLength;
    uint16_t disk;
    uint16_t internalAttributes;
    uint32_t externalAttributes;
    uint32_t localOffset;
} ZipCentralFile;

typedef struct ZIP_PACKED {
    uint32_t signature;
    uint16_t needed;
    uint16_t flags;
    uint16_t method;
    uint16_t time;
    uint16_t date;
    uint32_t crc;
    uint32_t compressedSize;
    uint32_t uncompressedSize;
    uint16_t nameLength;
    uint16_t extraLength;
} ZipLocalFile;

typedef struct ZIP_PACKED {
    uint16_t identifier;
    uint16_t size;
} ZipExtra;

// This normalized entry is owned by Partial for the archive object's lifetime.
// All sizes and localOffset are bytes. method selects stored or raw DEFLATE
// data, flags contains ZIP behavior bits, and crc validates the output bytes.
typedef struct {
    uint64_t compressedSize;
    uint64_t uncompressedSize;
    uint64_t localOffset;
    uint32_t crc;
    uint16_t flags;
    uint16_t method;
} ZipEntry;

_Static_assert(sizeof(ZipEnd) == 22, "ZIP end size");
_Static_assert(sizeof(Zip64Locator) == 20, "ZIP64 locator size");
_Static_assert(sizeof(Zip64End) == 56, "ZIP64 end size");
_Static_assert(sizeof(ZipCentralFile) == 46, "ZIP central file size");
_Static_assert(sizeof(ZipLocalFile) == 30, "ZIP local file size");

enum {
    ZipEndSignature = 0x06054b50,
    Zip64LocatorSignature = 0x07064b50,
    Zip64EndSignature = 0x06064b50,
    ZipCentralSignature = 0x02014b50,
    ZipLocalSignature = 0x04034b50,
    Zip64ExtraIdentifier = 1,
    ZipFlagEncrypted = 1,
    ZipMethodStored = 0,
    ZipMethodDeflate = 8,
};

static void SetZipError(NSError **output, NSString *format, ...)
    NS_FORMAT_FUNCTION(2, 3);

static void SetZipError(NSError **output, NSString *format, ...)
{
    if (!output) return;
    va_list arguments;
    va_start(arguments, format);
    NSString *message =
        [[NSString alloc] initWithFormat:format arguments:arguments];
    va_end(arguments);
    *output = [NSError errorWithDomain:ZipErrorDomain code:1
        userInfo:@{NSLocalizedDescriptionKey: message}];
}

static BOOL AddBytes(uint64_t first, uint64_t second, uint64_t *sum)
{
    return !__builtin_add_overflow(first, second, sum);
}

static BOOL ReadField(const uint8_t **cursor, const uint8_t *end,
                      void *output, size_t size)
{
    if ((size_t)(end - *cursor) < size) return NO;
    memcpy(output, *cursor, size);
    *cursor += size;
    return YES;
}

static BOOL NormalizeEntry(ZipCentralFile file, const uint8_t *extra,
                           size_t extraSize, ZipEntry *entry,
                           NSError **error)
{
    *entry = (ZipEntry){
        .compressedSize = file.compressedSize,
        .uncompressedSize = file.uncompressedSize,
        .localOffset = file.localOffset,
        .crc = file.crc,
        .flags = file.flags,
        .method = file.method,
    };
    uint32_t disk = file.disk;
    BOOL needs64 = entry->compressedSize == UINT32_MAX ||
        entry->uncompressedSize == UINT32_MAX ||
        entry->localOffset == UINT32_MAX || disk == UINT16_MAX;

    const uint8_t *cursor = extra;
    const uint8_t *end = extra + extraSize;
    BOOL found64 = NO;
    while (needs64 && (size_t)(end - cursor) >= sizeof(ZipExtra)) {
        ZipExtra field = {0};
        memcpy(&field, cursor, sizeof(field));
        cursor += sizeof(field);
        if ((size_t)(end - cursor) < field.size) {
            SetZipError(error, @"ZIP extra field exceeds its record");
            return NO;
        }
        if (field.identifier == Zip64ExtraIdentifier) {
            const uint8_t *fieldEnd = cursor + field.size;
            found64 = YES;
            if ((entry->uncompressedSize == UINT32_MAX &&
                 !ReadField(&cursor, fieldEnd, &entry->uncompressedSize, 8)) ||
                (entry->compressedSize == UINT32_MAX &&
                 !ReadField(&cursor, fieldEnd, &entry->compressedSize, 8)) ||
                (entry->localOffset == UINT32_MAX &&
                 !ReadField(&cursor, fieldEnd, &entry->localOffset, 8)) ||
                (disk == UINT16_MAX &&
                 !ReadField(&cursor, fieldEnd, &disk, 4))) {
                SetZipError(error, @"ZIP64 entry is incomplete");
                return NO;
            }
            break;
        }
        cursor += field.size;
    }
    if (needs64 && !found64) {
        SetZipError(error, @"ZIP64 entry has no ZIP64 extra field");
        return NO;
    }
    if (disk != 0) {
        SetZipError(error, @"split ZIP archives are unsupported");
        return NO;
    }
    if (entry->flags & ZipFlagEncrypted) {
        SetZipError(error, @"encrypted ZIP entries are unsupported");
        return NO;
    }
    if (entry->method != ZipMethodStored &&
        entry->method != ZipMethodDeflate) {
        SetZipError(error, @"unsupported ZIP compression method %u",
                    entry->method);
        return NO;
    }
    return YES;
}

@interface Partial ()
@property(nonatomic, strong) NSURL *url;
@property(nonatomic, strong) NSURLSession *session;
@property(nonatomic) uint64_t archiveSize;
@property(nonatomic, copy) NSDictionary<NSString *, NSValue *> *entries;
@end

@implementation Partial

+ (instancetype)partialZipWithURL:(NSURL *)url error:(NSError **)error
{
    return [[self alloc] initWithURL:url error:error];
}

- (instancetype)initWithURL:(NSURL *)url error:(NSError **)error
{
    self = [super init];
    if (!self) return nil;
    self.url = url;
    NSURLSessionConfiguration *configuration =
        NSURLSessionConfiguration.ephemeralSessionConfiguration;
    configuration.timeoutIntervalForRequest = 60;
    configuration.timeoutIntervalForResource = 180;
    self.session = [NSURLSession sessionWithConfiguration:configuration];
    if (![self loadArchiveSize:error] || ![self loadDirectory:error]) {
        return nil;
    }
    return self;
}

- (NSData *)sendRequest:(NSURLRequest *)request
               response:(NSHTTPURLResponse **)response
                  error:(NSError **)error
{
    dispatch_semaphore_t done = dispatch_semaphore_create(0);
    __block NSData *data = nil;
    __block NSHTTPURLResponse *http = nil;
    __block NSError *failure = nil;
    NSURLSessionDataTask *task = [self.session dataTaskWithRequest:request
        completionHandler:^(NSData *body, NSURLResponse *reply,
                            NSError *requestError) {
        data = body;
        http = [reply isKindOfClass:NSHTTPURLResponse.class] ?
            (NSHTTPURLResponse *)reply : nil;
        failure = requestError;
        dispatch_semaphore_signal(done);
    }];
    [task resume];
    if (dispatch_semaphore_wait(
            done, dispatch_time(DISPATCH_TIME_NOW, 185 * NSEC_PER_SEC))) {
        [task cancel];
        failure = [NSError errorWithDomain:NSURLErrorDomain
            code:NSURLErrorTimedOut userInfo:nil];
        data = nil;
    }
    if (response) *response = http;
    if (error) *error = failure;
    return data;
}

- (BOOL)loadArchiveSize:(NSError **)error
{
    NSMutableURLRequest *request =
        [NSMutableURLRequest requestWithURL:self.url];
    request.HTTPMethod = @"HEAD";
    NSHTTPURLResponse *response = nil;
    NSError *failure = nil;
    [self sendRequest:request response:&response error:&failure];
    int64_t length = response.expectedContentLength;
    if (failure || response.statusCode < 200 || response.statusCode >= 300 ||
        length <= 0) {
        if (error) {
            *error = failure;
            if (!*error) SetZipError(error, @"remote ZIP size is unavailable");
        }
        return NO;
    }
    self.archiveSize = (uint64_t)length;
    return YES;
}

- (NSData *)dataAtOffset:(uint64_t)offset
                    size:(uint64_t)size
                   error:(NSError **)error
{
    uint64_t end = 0;
    if (size > NSUIntegerMax || !AddBytes(offset, size, &end) ||
        end > self.archiveSize) {
        SetZipError(error, @"ZIP byte range is outside the archive");
        return nil;
    }
    if (size == 0) return NSData.data;
    NSMutableURLRequest *request =
        [NSMutableURLRequest requestWithURL:self.url];
    [request setValue:[NSString stringWithFormat:@"bytes=%llu-%llu",
        offset, end - 1] forHTTPHeaderField:@"Range"];
    NSHTTPURLResponse *response = nil;
    NSData *data = [self sendRequest:request response:&response error:error];
    if (!data) return nil;
    if (response.statusCode != 206 || data.length != (NSUInteger)size) {
        SetZipError(error, @"server returned an invalid ZIP byte range");
        return nil;
    }
    return data;
}

- (BOOL)loadDirectory:(NSError **)error
{
    uint64_t tailSize = MIN(self.archiveSize, UINT64_C(65557));
    NSData *tail = [self dataAtOffset:self.archiveSize - tailSize
                                size:tailSize error:error];
    if (!tail) return NO;

    ZipEnd end = {0};
    NSInteger endIndex = -1;
    for (NSInteger index = (NSInteger)tail.length - (NSInteger)sizeof(end);
         index >= 0; --index) {
        memcpy(&end, (const uint8_t *)tail.bytes + index, sizeof(end));
        if (end.signature == ZipEndSignature &&
            (NSUInteger)index + sizeof(end) + end.commentLength ==
                tail.length) {
            endIndex = index;
            break;
        }
    }
    if (endIndex < 0) {
        SetZipError(error, @"ZIP end record is missing");
        return NO;
    }

    uint64_t recordCount = end.records;
    uint64_t directorySize = end.directorySize;
    uint64_t directoryOffset = end.directoryOffset;
    if (endIndex >= (NSInteger)sizeof(Zip64Locator)) {
        Zip64Locator locator = {0};
        memcpy(&locator, (const uint8_t *)tail.bytes + endIndex -
               sizeof(locator), sizeof(locator));
        if (locator.signature == Zip64LocatorSignature) {
            Zip64End end64 = {0};
            NSData *data = [self dataAtOffset:locator.endOffset
                                         size:sizeof(end64) error:error];
            if (!data) return NO;
            memcpy(&end64, data.bytes, sizeof(end64));
            if (end64.signature != Zip64EndSignature ||
                end64.recordSize < 44 || locator.diskCount != 1 ||
                end64.disk != 0 || end64.directoryDisk != 0 ||
                end64.diskRecords != end64.records) {
                SetZipError(error, @"ZIP64 end record is invalid");
                return NO;
            }
            recordCount = end64.records;
            directorySize = end64.directorySize;
            directoryOffset = end64.directoryOffset;
        }
    }
    uint64_t directoryEnd = 0;
    uint64_t minimumSize = 0;
    if (end.disk != 0 || end.directoryDisk != 0 ||
        end.diskRecords != end.records ||
        recordCount > NSUIntegerMax ||
        __builtin_mul_overflow(recordCount,
                               (uint64_t)sizeof(ZipCentralFile),
                               &minimumSize) ||
        minimumSize > directorySize ||
        !AddBytes(directoryOffset, directorySize, &directoryEnd) ||
        directoryEnd > self.archiveSize) {
        SetZipError(error, @"ZIP central directory is invalid");
        return NO;
    }

    NSData *directory = [self dataAtOffset:directoryOffset
                                      size:directorySize error:error];
    if (!directory) return NO;
    NSMutableDictionary<NSString *, NSValue *> *entries =
        [NSMutableDictionary dictionaryWithCapacity:(NSUInteger)recordCount];
    const uint8_t *bytes = directory.bytes;
    NSUInteger cursor = 0;
    for (uint64_t index = 0; index < recordCount; ++index) {
        if (directory.length - cursor < sizeof(ZipCentralFile)) {
            SetZipError(error, @"ZIP central directory is truncated");
            return NO;
        }
        ZipCentralFile file = {0};
        memcpy(&file, bytes + cursor, sizeof(file));
        uint64_t recordSize = sizeof(file);
        if (file.signature != ZipCentralSignature ||
            !AddBytes(recordSize, file.nameLength, &recordSize) ||
            !AddBytes(recordSize, file.extraLength, &recordSize) ||
            !AddBytes(recordSize, file.commentLength, &recordSize) ||
            recordSize > directory.length - cursor) {
            SetZipError(error, @"ZIP central file record is invalid");
            return NO;
        }
        NSString *name = [[NSString alloc]
            initWithBytes:bytes + cursor + sizeof(file)
                   length:file.nameLength
                 encoding:NSUTF8StringEncoding];
        ZipEntry entry = {0};
        const uint8_t *extra =
            bytes + cursor + sizeof(file) + file.nameLength;
        if (!name || !NormalizeEntry(file, extra, file.extraLength,
                                     &entry, error)) {
            if (!name) SetZipError(error, @"ZIP file name is not UTF-8");
            return NO;
        }
        entries[name] = [NSValue value:&entry
                          withObjCType:@encode(ZipEntry)];
        cursor += (NSUInteger)recordSize;
    }
    self.entries = entries;
    return YES;
}

- (NSData *)getFileForPath:(NSString *)path error:(NSError **)error
{
    NSValue *value = self.entries[path];
    if (!value) {
        SetZipError(error, @"ZIP entry %@ is missing", path);
        return nil;
    }
    ZipEntry entry = {0};
    [value getValue:&entry size:sizeof(entry)];
    // shortcut: requested entries above 512 MiB exceed the app's safe memory
    // budget, stream the member if Apple ships a larger kernelcache.
    if (entry.compressedSize > ZipMaxEntryBytes ||
        entry.uncompressedSize > ZipMaxEntryBytes) {
        SetZipError(error, @"ZIP entry exceeds the 512 MiB memory limit");
        return nil;
    }

    NSData *localData = [self dataAtOffset:entry.localOffset
                                      size:sizeof(ZipLocalFile) error:error];
    if (!localData) return nil;
    ZipLocalFile local = {0};
    memcpy(&local, localData.bytes, sizeof(local));
    uint64_t dataOffset = entry.localOffset;
    if (local.signature != ZipLocalSignature ||
        local.method != entry.method ||
        !AddBytes(dataOffset, sizeof(local), &dataOffset) ||
        !AddBytes(dataOffset, local.nameLength, &dataOffset) ||
        !AddBytes(dataOffset, local.extraLength, &dataOffset)) {
        SetZipError(error, @"ZIP local file record is invalid");
        return nil;
    }
    NSData *compressed = [self dataAtOffset:dataOffset
                                       size:entry.compressedSize error:error];
    if (!compressed) return nil;

    NSData *output = nil;
    if (entry.method == ZipMethodStored) {
        if (entry.compressedSize != entry.uncompressedSize) {
            SetZipError(error, @"stored ZIP entry has unequal sizes");
            return nil;
        }
        output = compressed;
    } else {
        NSMutableData *inflated =
            [NSMutableData dataWithLength:(NSUInteger)entry.uncompressedSize];
        z_stream stream = {
            .next_in = (Bytef *)compressed.bytes,
            .avail_in = (uInt)compressed.length,
            .next_out = inflated.mutableBytes,
            .avail_out = (uInt)inflated.length,
        };
        int status = inflateInit2(&stream, -MAX_WBITS);
        if (status == Z_OK) status = inflate(&stream, Z_FINISH);
        inflateEnd(&stream);
        if (status != Z_STREAM_END ||
            stream.total_out != entry.uncompressedSize) {
            SetZipError(error, @"DEFLATE decompression failed (%d)", status);
            return nil;
        }
        output = inflated;
    }
    uLong crc = crc32(0L, Z_NULL, 0);
    crc = crc32(crc, output.bytes, (uInt)output.length);
    if ((uint32_t)crc != entry.crc) {
        SetZipError(error, @"ZIP entry checksum mismatch");
        return nil;
    }
    return output;
}

- (void)dealloc
{
    [self.session invalidateAndCancel];
}

@end
