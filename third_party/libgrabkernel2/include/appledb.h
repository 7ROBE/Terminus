#ifndef TERMINUS_APPLEDB_H
#define TERMINUS_APPLEDB_H

#import <Foundation/Foundation.h>

NSString *AppleDBFirmwareURL(NSString *os, NSString *build,
                             NSString *machine, BOOL *isOTA);

#endif
