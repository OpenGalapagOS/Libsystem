// SPDX-License-Identifier: Apache-2.0
// Files and folders, through stdio and the calls below it.
#include <bench.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

int bench_main(void)
{
	FILE *file = fopen("/tmp/finch", "w+");
	CHECK(file != NULL);
	fprintf(file, "beak %d\nwing\n", 7);
	fseek(file, 5, SEEK_SET);
	int size = 0;
	SAME(fscanf(file, "%d", &size), 1);
	SAME(size, 7);
	SAME(fclose(file), 0);

	struct stat its;
	SAME(stat("/tmp/finch", &its), 0);
	SAME(its.st_size, 12);
	CHECK(S_ISREG(its.st_mode) && its.st_nlink == 1 && its.st_mtimespec.tv_sec > 1700000000);
	SAME(lstat("/tmp", &its), 0);
	CHECK(S_ISLNK(its.st_mode));
	SAME(access("/tmp/finch", R_OK), 0);
	SAME(open("/tmp/none", O_RDONLY), -1);
	SAME(errno, ENOENT);
	SAME(open("/tmp/finch", O_CREAT | O_EXCL | O_RDWR, 0600), -1);
	SAME(errno, EEXIST);

	SAME(mkdir("/tmp/nest", 0755), 0);
	for (int one = 0; one < 100; one++) {
		char name[40];
		snprintf(name, sizeof(name), "/tmp/nest/egg-%d", one);
		int egg = open(name, O_CREAT | O_WRONLY | O_CLOEXEC, 0644);
		SAME(write(egg, name, 9), 9);
		SAME(close(egg), 0);
	}
	DIR *nest = opendir("/tmp/nest");
	CHECK(nest != NULL);
	int found = 0;
	for (struct dirent *one; (one = readdir(nest));) {
		found += one->d_type == DT_REG && one->d_namlen == strlen(one->d_name) && !strncmp(one->d_name, "egg-", 4);
	}
	closedir(nest);
	SAME(found, 100);
	SAME(rmdir("/tmp/nest"), -1);
	SAME(errno, ENOTEMPTY);
	char target[20] = "", path[1024];
	SAME(symlink("nest", "/tmp/tree"), 0);
	SAME(readlink("/tmp/tree", target, sizeof(target)), 4);
	CHECK(!strcmp(target, "nest") && !stat("/tmp/tree/egg-3", &its) && its.st_size == 9);
	int folder = open("/tmp/tree", O_RDONLY | O_DIRECTORY);
	SAME(fcntl(folder, F_GETPATH, path), 0);
	CHECK(!strcmp(path, "/private/tmp/nest"));
	SAME(chmod("/tmp/finch", 0400), 0);
	SAME(stat("/tmp/finch", &its), 0);
	SAME(its.st_mode & 0777, 0400);
	SAME(rename("/tmp/finch", "/tmp/nest/finch"), 0);
	SAME(unlink("/tmp/nest/finch"), 0);
	return bench_wrong;
}
