/* SPDX-License-Identifier: Apache-2.0 */
/* The older names of what <sysdir.h> has. */
#ifndef __NS_SYSTEM_DIRECTORIES_H__
#define __NS_SYSTEM_DIRECTORIES_H__

#include <sysdir.h>

typedef enum {
	NSApplicationDirectory = 1,
	NSDemoApplicationDirectory,
	NSDeveloperApplicationDirectory,
	NSAdminApplicationDirectory,
	NSLibraryDirectory,
	NSDeveloperDirectory,
	NSUserDirectory,
	NSDocumentationDirectory,
	NSDocumentDirectory,
	NSCoreServiceDirectory,
	NSAutosavedInformationDirectory,
	NSDesktopDirectory,
	NSCachesDirectory,
	NSApplicationSupportDirectory,
	NSAllApplicationsDirectory = 100,
	NSAllLibrariesDirectory = 101
} NSSearchPathDirectory;

typedef enum {
	NSUserDomainMask = 1,
	NSLocalDomainMask = 2,
	NSNetworkDomainMask = 4,
	NSSystemDomainMask = 8,
	NSAllDomainsMask = 0xffff
} NSSearchPathDomainMask;

typedef unsigned int NSSearchPathEnumerationState;

__BEGIN_DECLS
NSSearchPathEnumerationState NSStartSearchPathEnumeration(
    NSSearchPathDirectory directory, NSSearchPathDomainMask domains);
NSSearchPathEnumerationState NSGetNextSearchPathEnumeration(NSSearchPathEnumerationState state, char *path);
__END_DECLS

#endif /* __NS_SYSTEM_DIRECTORIES_H__ */
