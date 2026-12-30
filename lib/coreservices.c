// SPDX-License-Identifier: Apache-2.0
// libsystem_coreservices: where macOS keeps what (<sysdir.h>). The places are those of Apple's File System
// Programming Guide and of the headers of Foundation. Where these do not say whether a domain has one, it
// is left out for the network and otherwise a guess.
#include <NSSystemDirectories.h>
#include <errno.h>
#include <limits.h>
#include <string.h>

enum { USER = 1, LOCAL = 2, NETWORK = 4, SYSTEM = 8, EVERY = 15 };
static const char *const roots[] = {"~", "", "/Network", "/System"};

static const struct {
	unsigned char directory, domains;
	const char *path;
} places[] = {
	{NSApplicationDirectory, EVERY, "/Applications"},
	{NSDemoApplicationDirectory, EVERY, "/Applications/Demos"},
	{NSDeveloperApplicationDirectory, EVERY, "/Developer/Applications"},
	{NSAdminApplicationDirectory, EVERY, "/Applications/Utilities"},
	{NSLibraryDirectory, EVERY, "/Library"},
	{NSDeveloperDirectory, EVERY, "/Developer"},
	{NSUserDirectory, LOCAL | NETWORK, "/Users"},
	{NSDocumentationDirectory, EVERY, "/Library/Documentation"},
	{NSDocumentDirectory, USER, "/Documents"},
	{NSCoreServiceDirectory, SYSTEM, "/Library/CoreServices"},
	{NSAutosavedInformationDirectory, USER, "/Library/Autosave Information"},
	{NSDesktopDirectory, USER, "/Desktop"},
	{NSCachesDirectory, USER | LOCAL | SYSTEM, "/Library/Caches"},
	{NSApplicationSupportDirectory, USER | LOCAL | NETWORK, "/Library/Application Support"},
	{SYSDIR_DIRECTORY_DOWNLOADS, USER, "/Downloads"},
	{SYSDIR_DIRECTORY_INPUT_METHODS, EVERY, "/Library/Input Methods"},
	{SYSDIR_DIRECTORY_MOVIES, USER, "/Movies"},
	{SYSDIR_DIRECTORY_MUSIC, USER, "/Music"},
	{SYSDIR_DIRECTORY_PICTURES, USER, "/Pictures"},
	{SYSDIR_DIRECTORY_PRINTER_DESCRIPTION, SYSTEM, "/Library/Printers/PPDs"},
	{SYSDIR_DIRECTORY_SHARED_PUBLIC, USER, "/Public"},
	{SYSDIR_DIRECTORY_PREFERENCE_PANES, USER | LOCAL | SYSTEM, "/Library/PreferencePanes"},
	{NSAllApplicationsDirectory, EVERY, "/Applications"},
	{NSAllApplicationsDirectory, EVERY, "/Applications/Utilities"},
	{NSAllApplicationsDirectory, EVERY, "/Developer/Applications"},
	{NSAllApplicationsDirectory, EVERY, "/Applications/Demos"},
	{NSAllLibrariesDirectory, EVERY, "/Library"},
	{NSAllLibrariesDirectory, EVERY, "/Developer"},
};
#define PLACES (sizeof(places) / sizeof(places[0]))

// A state has the directory, the domains wanted, and which place in which domain is next.
#define STATE(directory, domains, next) ((unsigned)(directory) | (unsigned)(domains) << 8 | (unsigned)(next) << 12)

sysdir_search_path_enumeration_state sysdir_start_search_path_enumeration(
    sysdir_search_path_directory_t directory, sysdir_search_path_domain_mask_t domains)
{
	return STATE(directory & 0xff, domains & EVERY, 0);
}

sysdir_search_path_enumeration_state sysdir_get_next_search_path_enumeration(
    sysdir_search_path_enumeration_state state, char *path)
{
	unsigned directory = state & 0xff, domains = state >> 8 & EVERY;

	for (unsigned next = state >> 12; next < 4 * PLACES; next++) {
		unsigned domain = next / PLACES, place = next % PLACES;
		if (places[place].directory == directory && places[place].domains & domains & 1 << domain) {
			strlcpy(path, roots[domain], PATH_MAX);
			strlcat(path, places[place].path, PATH_MAX);
			return STATE(directory, domains, next + 1);
		}
	}
	return 0;
}

NSSearchPathEnumerationState NSStartSearchPathEnumeration(
    NSSearchPathDirectory directory, NSSearchPathDomainMask domains)
{
	return sysdir_start_search_path_enumeration(
	    (sysdir_search_path_directory_t)directory, (sysdir_search_path_domain_mask_t)domains);
}

NSSearchPathEnumerationState NSGetNextSearchPathEnumeration(NSSearchPathEnumerationState state, char *path)
{
	return sysdir_get_next_search_path_enumeration(state, path);
}

// libSystem calls it in the child of fork(2). Nothing here is kept in the process.
void _libcoreservices_fork_child(void) {}

// A user's own folder under /var/folders, which on macOS a service makes. There is none here, and
// confstr(3) then gives the folder in TMPDIR or /tmp for what is temporary.
char *_dirhelper(int which, char *path, size_t size)
{
	errno = ENOENT;
	return NULL;
}
