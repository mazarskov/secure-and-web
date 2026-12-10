#include "clipboard.h"

#import <AppKit/AppKit.h>

bool pm_clipboard_copy(const char *text, size_t bytes)
{
    if (text == NULL || bytes == 0) {
        return false;
    }

    @autoreleasepool {
        @try {
            NSData *password = [NSData dataWithBytesNoCopy:(void *)text length:bytes freeWhenDone:NO];
            NSPasteboardItem *item = [[NSPasteboardItem alloc] init];
            if (![item setData:[NSData data] forType:@"org.nspasteboard.ConcealedType"] ||
                ![item setData:password forType:NSPasteboardTypeString]) {
                return false;
            }
            NSPasteboard *pasteboard = [NSPasteboard generalPasteboard];
            [pasteboard clearContents];
            return [pasteboard writeObjects:@[item]];
        } @catch (NSException *exception) {
            (void)exception;
            return false;
        }
    }
}
