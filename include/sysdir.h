/* SPDX-License-Identifier: Apache-2.0 */
/* Where macOS keeps what: sysdir(3). The names, the numbers and what the functions do are those its manual
 * page gives. The text of a path begins with ~ for what is in the user's own folder. */
#ifndef __SYSDIR_H__
#define __SYSDIR_H__

#include <sys/cdefs.h>

typedef enum {
	SYSDIR_DIRECTORY_APPLICATION = 1,
	SYSDIR_DIRECTORY_DEMO_APPLICATION = 2,
	SYSDIR_DIRECTORY_DEVELOPER_APPLICATION = 3,
	SYSDIR_DIRECTORY_ADMIN_APPLICATION = 4,
	SYSDIR_DIRECTORY_LIBRARY = 5,
	SYSDIR_DIRECTORY_DEVELOPER = 6,
	SYSDIR_DIRECTORY_USER = 7,
	SYSDIR_DIRECTORY_DOCUMENTATION = 8,
	SYSDIR_DIRECTORY_DOCUMENT = 9,
	SYSDIR_DIRECTORY_CORESERVICE = 10,
	SYSDIR_DIRECTORY_AUTOSAVED_INFORMATION = 11,
	SYSDIR_DIRECTORY_DESKTOP = 12,
	SYSDIR_DIRECTORY_CACHES = 13,
	SYSDIR_DIRECTORY_APPLICATION_SUPPORT = 14,
	SYSDIR_DIRECTORY_DOWNLOADS = 15,
	SYSDIR_DIRECTORY_INPUT_METHODS = 16,
	SYSDIR_DIRECTORY_MOVIES = 17,
	SYSDIR_DIRECTORY_MUSIC = 18,
	SYSDIR_DIRECTORY_PICTURES = 19,
	SYSDIR_DIRECTORY_PRINTER_DESCRIPTION = 20,
	SYSDIR_DIRECTORY_SHARED_PUBLIC = 21,
	SYSDIR_DIRECTORY_PREFERENCE_PANES = 22,
	SYSDIR_DIRECTORY_ALL_APPLICATIONS = 100,
	SYSDIR_DIRECTORY_ALL_LIBRARIES = 101,
} sysdir_search_path_directory_t;

typedef enum {
	SYSDIR_DOMAIN_MASK_USER = 1 << 0,
	SYSDIR_DOMAIN_MASK_LOCAL = 1 << 1,
	SYSDIR_DOMAIN_MASK_NETWORK = 1 << 2,
	SYSDIR_DOMAIN_MASK_SYSTEM = 1 << 3,
	SYSDIR_DOMAIN_MASK_ALL = 0xffff,
} sysdir_search_path_domain_mask_t;

typedef unsigned int sysdir_search_path_enumeration_state;

__BEGIN_DECLS
sysdir_search_path_enumeration_state sysdir_start_search_path_enumeration(
    sysdir_search_path_directory_t directory, sysdir_search_path_domain_mask_t domains);
/* Puts the next path into PATH_MAX bytes at path. When there is no more it gives 0, and leaves them. */
sysdir_search_path_enumeration_state sysdir_get_next_search_path_enumeration(
    sysdir_search_path_enumeration_state state, char *path);
__END_DECLS

#endif /* __SYSDIR_H__ */
