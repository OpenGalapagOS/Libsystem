// SPDX-License-Identifier: Apache-2.0
// The answers of dyld's library that the libraries ask for in the bench (bench.py): what is loaded was
// loaded before the program began, nothing is loaded later, and there is no shared cache.
#include <dlfcn.h>
#include <mach-o/dyld.h>
#include <mach-o/dyld_priv.h>
#include <mach-o/getsect.h>
#include <mach-o/loader.h>
#include <mach-o/nlist.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int bench_wrong;
extern int bench_main(void);
int bench_start(void)
{
	int wrong = bench_main();
	fflush(stdout);
	return wrong != 0;
}
// Written by bench.py: every library, where it is, and whether there is Objective-C in it.
struct {
	const struct mach_header_64 *header;
	unsigned long size, objc;
	char path[104];
} bench_images[96] = {{(void *)-1}};

const char *__progname = "test";
void _dyld_initializer(void) {}
dyld_platform_t dyld_get_active_platform(void) { return PLATFORM_MACOS; }
bool dyld_program_sdk_at_least(dyld_build_version_t version) { return true; }
bool dyld_program_minos_at_least(dyld_build_version_t version) { return true; }
bool dyld_sdk_at_least(const struct mach_header *header, dyld_build_version_t version) { return true; }
uint32_t dyld_get_program_sdk_version(void) { return 0x1a0500; }
uint32_t dyld_get_program_min_os_version(void) { return 0x1a0500; }
uint64_t dyld_get_program_sdk_version_token(void) { return 0x1a0500; }
int32_t NSVersionOfLinkTimeLibrary(const char *name) { return -1; }
bool dyld_process_is_restricted(void) { return false; }
bool dyld_shared_cache_some_image_overridden(void) { return false; }
const void *_dyld_get_shared_cache_range(size_t *length) { return NULL; }
bool _dyld_is_memory_immutable(const void *address, size_t length) { return false; }
const void *_dyld_for_objc_header_opt_ro(void) { return NULL; }
void *_dyld_for_objc_header_opt_rw(void) { return NULL; }
const char *_dyld_get_objc_selector(const char *name) { return NULL; }
void _dyld_for_each_objc_class(const char *name, void (^each)(void *, bool, bool *)) {}
void _dyld_for_each_objc_protocol(const char *name, void (^each)(void *, bool, bool *)) {}
uint32_t _dyld_objc_class_count(void) { return 0; }
// Each library was linked for the address 0.
intptr_t _dyld_get_image_slide(const struct mach_header *header) { return (intptr_t)header; }
const struct mach_header *_dyld_get_image_header(uint32_t index) { return (void *)bench_images[index].header; }
uint32_t _dyld_image_count(void)
{
	uint32_t count = 0;

	while (count < 96 && bench_images[count].header != NULL) count++;
	return count;
}
const char *_dyld_get_image_name(uint32_t index) { return bench_images[index].path; }
intptr_t _dyld_get_image_vmaddr_slide(uint32_t index) { return (intptr_t)bench_images[index].header; }
int _NSGetExecutablePath(char *path, uint32_t *size)
{
	return strlcpy(path, "/test", *size) < *size ? 0 : -1;
}
// Of a start on the same stack, which the bench has none of.
void _dyld_stack_range(const void **bottom, const void **top) { *bottom = *top = NULL; }
bool _dyld_get_image_uuid(const struct mach_header *header, uuid_t uuid) { return false; }
extern const struct mach_header _mh_dylib_header;
const struct mach_header *_dyld_get_prog_image_header(void) { return &_mh_dylib_header; }
// What a thread has to do at its end. The first thread ends with the process, and does none of it.
struct at_end {
	struct at_end *next;
	void (*function)(void *);
	void *of;
};
static pthread_key_t ends;
static void ended(void *list)
{
	for (struct at_end *one = list, *next; one != NULL; one = next) {
		next = one->next;
		one->function(one->of);
		free(one);
	}
}
static void make_ends(void) { pthread_key_create(&ends, ended); }
void _tlv_atexit(void (*function)(void *), void *of)
{
	static pthread_once_t once = PTHREAD_ONCE_INIT;
	struct at_end *one = malloc(sizeof(*one));

	pthread_once(&once, make_ends);
	*one = (struct at_end){pthread_getspecific(ends), function, of};
	pthread_setspecific(ends, one);
}
void _tlv_exit(void) {}
static const struct segment_command_64 *segment(const struct mach_header_64 *header, const char *name)
{
	const struct load_command *command = (const void *)(header + 1);

	for (unsigned at = 0; at < header->ncmds; at++, command = (const void *)((const char *)command + command->cmdsize)) {
		if (command->cmd == LC_SEGMENT_64 && !strcmp(((const struct segment_command_64 *)command)->segname, name)) {
			return (const void *)command;
		}
	}
	return NULL;
}
// Whether a library is at the path, which for a framework may leave out the version.
static bool is_at(const char *library, const char *path)
{
	const char *version = strstr(library, ".framework/Versions/"), *name = strrchr(library, '/');

	if (!strcmp(path, library)) {
		return true;
	}
	size_t folder = version != NULL ? (size_t)(version - library) + strlen(".framework") : 0;
	return folder != 0 && !strncmp(path, library, folder) && !strcmp(path + folder, name);
}
void *dlopen(const char *path, int mode)
{
	if (path == NULL) {
		return RTLD_DEFAULT;
	}
	for (int at = 0; at < 96 && bench_images[at].header != NULL; at++) {
		if (is_at(bench_images[at].path, path)) {
			return (void *)bench_images[at].header;
		}
	}
	return NULL;
}
int dlclose(void *handle) { return 0; }
// Calls for each name that a library gives to others, until it is told to stop.
static void names_of(const struct mach_header_64 *header, bool (^each)(const char *, void *))
{
	const struct load_command *command = (const void *)(header + 1);

	for (unsigned at = 0; at < header->ncmds; at++, command = (const void *)((const char *)command + command->cmdsize)) {
		if (command->cmd == LC_SYMTAB) {
			const struct symtab_command *table = (const void *)command;
			// The table is in the segment __LINKEDIT, which is not where it is in the file.
			const struct segment_command_64 *last = segment(header, SEG_LINKEDIT);
			const char *file = (const char *)header + last->vmaddr - last->fileoff;
			const struct nlist_64 *symbols = (const void *)(file + table->symoff);
			for (unsigned one = 0; one < table->nsyms; one++) {
				const char *has = file + table->stroff + symbols[one].n_un.n_strx;
				if (symbols[one].n_type == (N_SECT | N_EXT) && has[0] == '_' &&
				    each(has + 1, (char *)header + symbols[one].n_value)) {
					return;
				}
			}
		}
	}
}
void *dlsym(void *handle, const char *name)
{
	__block void *found = NULL;
	bool every = (unsigned long)handle + 16 < 32; // RTLD_DEFAULT and its kin

	for (int at = 0; at < 96 && bench_images[at].header != NULL && found == NULL; at++) {
		if (every || bench_images[at].header == handle) {
			names_of(bench_images[at].header, ^bool(const char *has, void *where) {
				found = !strcmp(has, name) ? where : NULL;
				return found != NULL;
			});
		}
	}
	return found;
}
char *dlerror(void) { return "nothing is loaded here"; }
int dladdr(const void *address, Dl_info *info)
{
	for (int at = 0; at < 96 && bench_images[at].header != NULL; at++) {
		if ((unsigned long)address - (unsigned long)bench_images[at].header < bench_images[at].size) {
			*info = (Dl_info){bench_images[at].path, (void *)bench_images[at].header};
			names_of(bench_images[at].header, ^bool(const char *has, void *where) {
				if (where <= address && where >= info->dli_saddr) {
					info->dli_sname = has;
					info->dli_saddr = where;
				}
				return false;
			});
			return 1;
		}
	}
	return 0;
}
const struct mach_header *dyld_image_header_containing_address(const void *address)
{
	for (int at = 0; at < 96 && bench_images[at].header != NULL; at++) {
		if ((unsigned long)address - (unsigned long)bench_images[at].header < bench_images[at].size) {
			return (const void *)bench_images[at].header;
		}
	}
	return NULL;
}
bool _dyld_find_unwind_sections(void *address, struct dyld_unwind_sections *found)
{
	const struct mach_header *header = dyld_image_header_containing_address(address);
	unsigned long frames = 0, compact = 0;

	if (header == NULL) {
		return false;
	}
	found->mh = header;
	found->dwarf_section = getsectiondata((const void *)header, "__TEXT", "__eh_frame", &frames);
	found->dwarf_section_length = frames;
	found->compact_unwind_section = getsectiondata((const void *)header, "__TEXT", "__unwind_info", &compact);
	found->compact_unwind_section_length = compact;
	return true;
}
const char *dyld_image_path_containing_address(const void *address)
{
	const struct mach_header *header = dyld_image_header_containing_address(address);

	for (int at = 0; at < 96 && header != NULL; at++) {
		if ((const void *)bench_images[at].header == (const void *)header) return bench_images[at].path;
	}
	return NULL;
}

// A variable of a thread. bench.py wrote which of the thread's places has those of the library, and host.c
// fills it when it is asked. No register but the answer's may change, and on arm64 two more.
#if defined(__x86_64__)
__asm__(".globl __tlv_bootstrap\n__tlv_bootstrap:\n\tmovq 8(%rdi), %rax\n\tmovq %gs:0(,%rax,8), %rax\n"
        "\ttestq %rax, %rax\n\tjne 1f\n\tmovl $0x20003e8, %eax\n\tud2\n1:\taddq 16(%rdi), %rax\n\tret\n");
#else
__asm__(".globl __tlv_bootstrap\n.p2align 2\n__tlv_bootstrap:\n\tldr x16, [x0, #8]\n\tmrs x17, TPIDRRO_EL0\n"
        "\tldr x17, [x17, x16, lsl #3]\n\tcbnz x17, 1f\n\tstp x0, x1, [sp, #-16]!\n\tmov w16, #1000\n\t.long 0\n"
        "\tmov x17, x0\n\tldp x0, x1, [sp], #16\n1:\tldr x16, [x0, #16]\n\tadd x0, x17, x16\n\tret\n");
#endif

struct _dyld_section_info_result _dyld_lookup_section_info(const struct mach_header *header,
    _dyld_section_location_info_t location, enum _dyld_section_location_kind kind)
{
	static const char *const names[] = {
		[_dyld_section_location_objc_image_info] = "__objc_imageinfo",
		[_dyld_section_location_data_sel_refs] = "__objc_selrefs",
		[_dyld_section_location_data_msg_refs] = "__objc_msgrefs",
		[_dyld_section_location_data_class_refs] = "__objc_classrefs",
		[_dyld_section_location_data_super_refs] = "__objc_superrefs",
		[_dyld_section_location_data_protocol_refs] = "__objc_protorefs",
		[_dyld_section_location_data_class_list] = "__objc_classlist",
		[_dyld_section_location_data_non_lazy_class_list] = "__objc_nlclslist",
		[_dyld_section_location_data_stub_list] = "__objc_stublist",
		[_dyld_section_location_data_category_list] = "__objc_catlist",
		[_dyld_section_location_data_category_list2] = "__objc_catlist2",
		[_dyld_section_location_data_non_lazy_category_list] = "__objc_nlcatlist",
		[_dyld_section_location_data_protocol_list] = "__objc_protolist",
		[_dyld_section_location_data_objc_fork_ok] = "__objc_fork_ok",
		[_dyld_section_location_data_raw_isa] = "__objc_rawisa",
		[_dyld_section_location_count] = NULL,
	};
	static const char *const segments[] = {"__DATA", "__DATA_CONST", "__DATA_DIRTY", "__AUTH", "__AUTH_CONST"};

	if (names[kind] != NULL) {
		for (int at = 0; at < 5; at++) {
			unsigned long size = 0;
			void *found = getsectiondata((const struct mach_header_64 *)header, segments[at], names[kind], &size);
			if (found != NULL) {
				return (struct _dyld_section_info_result){found, size};
			}
		}
	}
	return (struct _dyld_section_info_result){NULL, 0};
}

static _dyld_objc_notify_init2 before_start;

void _dyld_objc_register_callbacks(const struct _dyld_objc_callbacks *given)
{
	const struct _dyld_objc_callbacks_v4 *callbacks = (const void *)given;
	struct _dyld_objc_notify_mapped_info infos[16] = {};
	int count = 0;

	for (int at = 0; at < 96 && bench_images[at].header != NULL; at++) {
		if (bench_images[at].objc) {
			infos[count].mh = (const struct mach_header *)bench_images[at].header;
			infos[count++].path = bench_images[at].path;
		}
	}
	callbacks->mapped(count, infos, ^(uint32_t image) {});
	before_start = callbacks->init;
}

// dyld says of each library that its own code is about to start, which is after libSystem's.
void bench_begin(void)
{
	for (int at = 0; at < 96 && bench_images[at].header != NULL; at++) {
		if (bench_images[at].objc && before_start != NULL) {
			before_start(&(struct _dyld_objc_notify_mapped_info){
			    .mh = (const struct mach_header *)bench_images[at].header, .path = bench_images[at].path});
		}
	}
}
