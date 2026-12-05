
#include "detector.h"
#include <math.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <dirent.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
/* TODO: implement the three functions described in detector.h.
 * Hints: count byte frequencies in a size_t[256] table,
 *        H = -sum(p * log2(p)) over bytes with p > 0,
 *        use lstat()/O_NOFOLLOW so symlinks are never followed. */

double shannon_entropy(const uint8_t *buf, size_t len)
{
    if (buf == NULL || len == 0)
        return 0.0;

    size_t freq[256] = {0};

    /* Count the frequency of every possible byte */
    for (size_t i = 0; i < len; i++) {
        freq[buf[i]]++;
    }

    double entropy = 0.0;

    /* Calculate Shannon entropy */
    for (size_t i = 0; i < 256; i++) {
        if (freq[i] > 0) {
            double p = (double)freq[i] / len;
            entropy -= p * log2(p);
        }
    }

    return entropy;
}

int looks_encrypted(const char *path, double threshold)
{
    if (path == NULL)
        return -1;

    struct stat st;

    /* Check the path without following symbolic links */
    if (lstat(path, &st) != 0)
        return -1;

    /* Only regular files are allowed */
    if (!S_ISREG(st.st_mode))
        return -1;

    /* Open safely: never follow symlinks */
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
    if (fd == -1)
        return -1;

    /* Verify that the opened file is still the same regular file */
    struct stat opened_st;

    if (fstat(fd, &opened_st) != 0 ||
        !S_ISREG(opened_st.st_mode) ||
        opened_st.st_dev != st.st_dev ||
        opened_st.st_ino != st.st_ino) {
        close(fd);
        return -1;
    }

    /* Allocate space for the first 1 MiB */
    size_t max_size = 1024 * 1024;
    uint8_t *buffer = malloc(max_size);

    if (buffer == NULL) {
        close(fd);
        return -1;
    }

    /* Read up to 1 MiB */
    size_t total_read = 0;

    while (total_read < max_size) {
        ssize_t n = read(fd, buffer + total_read,
                         max_size - total_read);

        if (n > 0) {
            total_read += (size_t)n;
        } else if (n == 0) {
            break;
        } else if (errno == EINTR) {
            continue;
        } else {
            free(buffer);
            close(fd);
            return -1;
        }
    }

    close(fd);

    /* Empty files are not considered encrypted */
    if (total_read == 0) {
        free(buffer);
        return 0;
    }

    double entropy = shannon_entropy(buffer, total_read);

    free(buffer);

    return (entropy >= threshold) ? 1 : 0;
}
size_t scan_dir(const char *dir, double threshold,
                char **flagged, size_t max)
{
    if (dir == NULL || (max > 0 && flagged == NULL))
        return 0;

    /* Check that the supplied path is a real directory, not a symlink */
    struct stat st;

    if (lstat(dir, &st) != 0 || !S_ISDIR(st.st_mode))
        return 0;

    /* Open the directory without following symlinks */
    int dfd = open(dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);

    if (dfd == -1)
        return 0;

    DIR *dp = fdopendir(dfd);

    if (dp == NULL) {
        close(dfd);
        return 0;
    }

    size_t count = 0;
    struct dirent *entry;

    while (count < max && (entry = readdir(dp)) != NULL) {

        /* Ignore current and parent directory entries */
        if (strcmp(entry->d_name, ".") == 0 ||
            strcmp(entry->d_name, "..") == 0)
            continue;

        /* Check the entry without following symbolic links */
        struct stat file_st;

        if (fstatat(dfd, entry->d_name, &file_st,
                    AT_SYMLINK_NOFOLLOW) != 0)
            continue;

        /* Only process regular files */
        if (!S_ISREG(file_st.st_mode))
            continue;

        /* Calculate the memory needed for the full path */
        size_t dir_len = strlen(dir);
        size_t name_len = strlen(entry->d_name);
        int need_slash = (dir_len > 0 && dir[dir_len - 1] != '/');

        if (dir_len > SIZE_MAX - name_len - (size_t)need_slash - 1)
            continue;

        size_t path_len = dir_len + name_len +
                          (size_t)need_slash + 1;

        char *full_path = malloc(path_len);

        if (full_path == NULL)
            continue;

        /* Construct the full path */
        snprintf(full_path, path_len, "%s%s%s",
                 dir, need_slash ? "/" : "", entry->d_name);

        /* Check the file's entropy */
        if (looks_encrypted(full_path, threshold) == 1) {
            flagged[count] = full_path;
            count++;
        } else {
            free(full_path);
        }
    }

    closedir(dp);

    return count;
}
