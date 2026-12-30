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
// The private load call returned success.
@property(nonatomic) BOOL loaded;
// Objective-C raised before the private call returned normally.
@property(nonatomic) BOOL exceptionRaised;
// aned owns this program until the transport's unload ticket completes.
@property(nonatomic) uint64_t programHandle;
// The loaded model reports these port counts. Carrier validation checks them.
@property(nonatomic) uint32_t numInputs;
@property(nonatomic) uint32_t numOutputs;
// The private service supplies this error when loaded is false.
@property(nonatomic, strong, nullable) NSError* loadError;
@end

@interface KRWTransport : NSObject

- (BOOL)startForTarget:(const KRWTarget*)target error:(NSError**)error;
- (nullable KRWModelLoadResult*)loadModelData:(NSData*)data operation:(KRWModelOperation)operation error:(NSError**)error;
- (void)acknowledgeObservedLoadResult:(KRWModelLoadResult*)result;
- (BOOL)drainPendingUnloadsWithTimeout:(NSTimeInterval)timeout error:(NSError**)error;

@end

NS_ASSUME_NONNULL_END
