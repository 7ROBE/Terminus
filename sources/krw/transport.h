#import <Foundation/Foundation.h>
#import "target.h"

NS_ASSUME_NONNULL_BEGIN

// Identifies the mapped store performed by one ANE model.
typedef NS_ENUM(NSUInteger, KRWModelOperation) {
    KRWModelOperationZero,
    KRWModelOperationMaximum,
    KRWModelOperationExactWrite,
};

@interface KRWModelLoadResult : NSObject
@property(nonatomic) BOOL loaded;
@property(nonatomic) BOOL exceptionRaised;
@property(nonatomic) uint64_t programHandle;
@property(nonatomic) uint32_t numInputs;
@property(nonatomic) uint32_t numOutputs;
@property(nonatomic, strong, nullable) NSError* loadError;
@end

@interface KRWTransport : NSObject

- (BOOL)startForTarget:(const KRWTarget*)target error:(NSError**)error;
- (nullable KRWModelLoadResult*)loadModelData:(NSData*)data operation:(KRWModelOperation)operation error:(NSError**)error;
- (void)acknowledgeObservedLoadResult:(KRWModelLoadResult*)result;
- (BOOL)drainPendingUnloadsWithTimeout:(NSTimeInterval)timeout error:(NSError**)error;

@end

NS_ASSUME_NONNULL_END
