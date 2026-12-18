#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <time.h>
#include <errno.h>

#define BIT_r 1
#define BIT_w 2
#define BIT_rw 4
#define BIT_t 8
#define BIT_s 16
#define BIT_d 32
#define FIFO_FILE "./tmp/fifo"

static int bitset, permission, edit_lock = -1, snapshot_fd = -1;
static pid_t ofm;
static char *filename, tempfile[] = "tempXXXXXX";
static sigset_t signals, original_mask;

static int is_zombie(pid_t pid)
{
    char path[64], line[4096];
    snprintf(path, sizeof(path), "/proc/%d/stat", pid);
    FILE *state = fopen(path, "r");
    int zombie = 0;
    if (state != NULL) {
        if (fgets(line, sizeof(line), state) != NULL) {
            char *end = strrchr(line, ')');
            zombie = end && end[1] == ' ' && end[2] == 'Z';
        }
        fclose(state);
    }
    return zombie;
}

static int daemon_alive(void)
{
    /* A zombie still has a PID but can no longer grant edit permission. */
    return kill(ofm, 0) == 0 && !is_zombie(ofm);
}

static const char *parse_options(int argc, char **argv)
{
    if (argc < 3 || (strcmp(argv[2], "-r") != 0 && strcmp(argv[2], "-w") != 0 &&
                     strcmp(argv[2], "-rw") != 0))
        return "Read / Write option error. Available = < -r | -w | -rw >\n";
    filename = argv[1];
    for (int i = 2; i < argc; ++i) {
        if (strcmp(argv[i], "-r") == 0)
            bitset |= BIT_r;
        else if (strcmp(argv[i], "-w") == 0)
            bitset |= BIT_w;
        else if (strcmp(argv[i], "-rw") == 0)
            bitset |= BIT_rw;
        else if (strcmp(argv[i], "-t") == 0)
            bitset |= BIT_t;
        else if (strcmp(argv[i], "-s") == 0)
            bitset |= BIT_s;
        else if (strcmp(argv[i], "-d") == 0)
            bitset |= BIT_d;
        else
            return "Option error. AVAILABLE = < [-r | -w | -rw] | -t | -s | -d >\n";
    }
    if (!!(bitset & BIT_r) + !!(bitset & BIT_w) + !!(bitset & BIT_rw) > 1)
        return "THERE IS MORE THAN 1 READ/WRITE OPTION.\n VALID = ONLY ONE OF < -r | -w | -rw >";
    return NULL;
}

static int parse(int argc, char **argv)
{
    const char *error = parse_options(argc, argv);
    /* Keep the original process discovery, without trusting a failed read. */
    if (error)
        errno = 0;
    FILE *stream = popen("ps -C ssu_ofm", "r");
    if (stream != NULL) {
        char buffer[256];
        if (fgets(buffer, sizeof(buffer), stream) != NULL) {
            int pid;
            while (fscanf(stream, "%d", &pid) == 1) {
                /* Original diagnostics followed pclose with the first PID's
                 * remaining columns still buffered, even for a stale PID. */
                if (error)
                    break;
                if (pid > 0) {
                    /* A process can disappear after ps captured its PID.
                     * Permission errors alone do not mean it has exited. */
                    if (!is_zombie(pid) && (kill(pid, 0) == 0 || errno != ESRCH)) {
                        ofm = pid;
                        break;
                    }
                }
                if (fgets(buffer, sizeof(buffer), stream) == NULL)
                    break;
            }
        }
        pclose(stream);
    }
    if (error) {
        /* With just a filename the original dereferenced a missing mode. */
        if (argc == 2)
            errno = EINVAL;
        perror(error);
        return -1;
    }
    return 0;
}

static int wait_child(pid_t child)
{
    int status;
    pid_t result;
    do {
        result = waitpid(child, &status, 0);
    } while (result < 0 && errno == EINTR);
    if (result < 0 || !WIFEXITED(status))
        return -1;
    return WEXITSTATUS(status);
}

static int run_cat(void)
{
    /* Keep the original stdio buffering: redirected child output can precede
     * the parent's buffered report. exec/_exit do not flush the child's copy. */
    pid_t child = fork();
    if (child < 0)
        return -1;
    if (child == 0) {
        sigprocmask(SIG_SETMASK, &original_mask, NULL);
        execl("/bin/cat", "cat", filename, (char *)NULL);
        perror("execl(cat)");
        _exit(127);
    }
    /* GNU cat reports I/O errors itself and exits with 1. The original
     * client still finished -r normally or continued to the -rw prompt.
     * Keep exec, signal and wait failures separate. */
    int status = wait_child(child);
    return status == 1 ? 0 : status;
}

static void waiting(void)
{
    printf("Waiting for Token...%s", filename);
    if (bitset & BIT_t) {
        time_t seconds = time(NULL);
        struct tm value;
        if (localtime_r(&seconds, &value) != NULL)
            printf("[%d-%02d-%02d %02d:%02d:%02d]", value.tm_year + 1900,
                   value.tm_mon + 1, value.tm_mday, value.tm_hour, value.tm_min, value.tm_sec);
    }
    if ((bitset & BIT_w) || (bitset & BIT_t))
        printf("\n");
}

static int receive_signal(long seconds, long nanoseconds)
{
    siginfo_t info;
    struct timespec interval = {.tv_sec = seconds, .tv_nsec = nanoseconds};
    int signo = sigtimedwait(&signals, &info, &interval);
    if (signo < 0)
        return errno == EINTR || errno == EAGAIN ? 0 : -1;
    if (info.si_pid != ofm)
        return 0;
    if (signo == SIGUSR2) {
        printf("Can't Manage File(%s) : Incorrect ofm filename\n", filename);
        return -1;
    }
    if (signo == SIGUSR1)
        permission = 1;
    return 0;
}

static int request_edit(void)
{
    int fd = open(FIFO_FILE, O_WRONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        printf("error in fifoopen\n");
        return -1;
    }
    struct stat info;
    if (fstat(fd, &info) < 0 || !S_ISFIFO(info.st_mode)) {
        close(fd);
        printf("error in fifoopen\n");
        return -1;
    }
    time_t last_print = 0;
    for (;;) {
        if (!daemon_alive()) {
            close(fd);
            return -1;
        }
        if (flock(fd, LOCK_EX | LOCK_NB) == 0) {
            int unread;
            if (ioctl(fd, FIONREAD, &unread) < 0) {
                close(fd);
                return -1;
            }
            if (unread == 0)
                break;
            flock(fd, LOCK_UN);
        } else if (errno != EWOULDBLOCK && errno != EINTR) {
            close(fd);
            return -1;
        }
        time_t now = time(NULL);
        if (now != last_print) {
            waiting();
            last_print = now;
        }
        if (receive_signal(0, 10000000) < 0) {
            close(fd);
            return -1;
        }
    }
    size_t length = strlen(filename) + ((bitset & BIT_rw) ? 1u : 0u);
    long atomic_limit = fpathconf(fd, _PC_PIPE_BUF);
    ssize_t written = -1;
    if (atomic_limit > 0 && length <= (size_t)atomic_limit && length <= 4096) {
        do {
            written = write(fd, filename, length);
        } while (written < 0 && errno == EINTR);
    }
    if (written != (ssize_t)length || kill(ofm, SIGUSR1) < 0) {
        printf("write error in fifo write\n");
        close(fd);
        return -1;
    }
    /* Do not let the next writer notify the daemon before it consumes this name. */
    for (;;) {
        int unread;
        if (ioctl(fd, FIONREAD, &unread) < 0) {
            close(fd);
            return -1;
        }
        if (unread == 0) {
            close(fd);
            fd = -1;
            break;
        }
        if (!daemon_alive() || receive_signal(0, 10000000) < 0) {
            close(fd);
            return -1;
        }
        time_t now = time(NULL);
        if (!permission && now != last_print) {
            waiting();
            last_print = now;
        }
    }
    /* Check for an immediate rejection first. A fast grant still needs the
     * original first wait message unless we printed it during FIFO contention. */
    if (!permission && receive_signal(0, 0) < 0)
        return -1;
    if (last_print == 0)
        waiting();
    while (!permission) {
        if (!daemon_alive() || receive_signal(1, 0) < 0)
            return -1;
        if (!permission)
            waiting();
    }
    return 0;
}

/* Keeping the descriptor open prevents inode reuse after a replacement. */
static int same_entry(int fd, int directory, const char *name)
{
    struct stat opened, named;
    if (fstat(fd, &opened) < 0 ||
        fstatat(directory, name, &named, AT_SYMLINK_NOFOLLOW) < 0)
        return 0;
    if (opened.st_dev == named.st_dev && opened.st_ino == named.st_ino)
        return 1;
    errno = ESTALE;
    return 0;
}

static int remove_snapshot(void)
{
    if (!same_entry(snapshot_fd, AT_FDCWD, tempfile))
        return -1;

    /* A check followed by unlink(tempfile) could remove a new arrival.
     * Move the entry into a private directory and verify what moved. */
    char stage[] = ".ssu-vim-XXXXXX";
    if (mkdtemp(stage) == NULL)
        return -1;
    int dir = open(stage, O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dir < 0)
        return -1;
    struct stat info;
    if (fstat(dir, &info) < 0 || info.st_uid != geteuid() || (info.st_mode & 0077)) {
        close(dir);
        return -1;
    }
    int result = -1;
    if (renameat2(AT_FDCWD, tempfile, dir, tempfile, RENAME_NOREPLACE) == 0) {
        if (same_entry(snapshot_fd, dir, tempfile))
            result = unlinkat(dir, tempfile, 0);
        /* Never overwrite an entry that appeared while restoring a swap. */
        if (result < 0 &&
            renameat2(dir, tempfile, AT_FDCWD, tempfile, RENAME_NOREPLACE) < 0)
            fprintf(stderr, "%s/%s: %s\n", stage, tempfile, strerror(errno));
    }
    if (!same_entry(dir, AT_FDCWD, stage) || rmdir(stage) < 0)
        result = -1;
    close(dir);
    return result;
}

static int edit_file(int was_regular)
{
    edit_lock = open("tmp", O_RDONLY | O_DIRECTORY);
    if (edit_lock < 0 || flock(edit_lock, LOCK_EX) < 0)
        return -1;
    int output = mkostemp(tempfile, O_CLOEXEC);
    if (output < 0)
        return -1;
    snapshot_fd = output;
    /* A regular file may have been replaced while we waited. Do not block
     * opening a FIFO or copy a device stream while holding the edit token.
     * Check the opened file, allowing a different regular file at this path. */
    int input = open(filename, O_RDONLY | O_CLOEXEC | (was_regular ? O_NONBLOCK : 0));
    struct stat current;
    if (input < 0 || (was_regular &&
                      (fstat(input, &current) < 0 || !S_ISREG(current.st_mode)))) {
        if (input >= 0)
            close(input);
        return -1;
    }
    char buffer[8192];
    int success = 1;
    for (;;) {
        ssize_t count = read(input, buffer, sizeof(buffer));
        if (count < 0 && errno == EINTR)
            continue;
        if (count < 0) {
            success = 0;
            break;
        }
        if (count == 0)
            break;
        ssize_t offset = 0;
        while (offset < count) {
            ssize_t size = write(output, buffer + offset, (size_t)(count - offset));
            if (size < 0 && errno == EINTR)
                continue;
            if (size <= 0) {
                success = 0;
                break;
            }
            offset += size;
        }
        if (!success)
            break;
    }
    close(input);
    if (!success)
        return -1;
    /* Pin the original file across Vim without leaking it into the editor. */
    int pin = fcntl(output, F_DUPFD_CLOEXEC, 3);
    if (pin < 0)
        return -1;
    snapshot_fd = pin;
    if (close(output) < 0)
        return -1;
    pid_t child = fork();
    if (child < 0)
        return -1;
    if (child == 0) {
        /* The inherited directory lock survives wrapper-only termination. */
        sigprocmask(SIG_SETMASK, &original_mask, NULL);
        execl("/usr/bin/vim", "vim", filename, (char *)NULL);
        perror("execl(vim)");
        _exit(127);
    }
    return wait_child(child);
}

int main(int argc, char **argv)
{
    /* waitpid needs child exit statuses even if the launcher ignored SIGCHLD. */
    struct sigaction children = {.sa_handler = SIG_DFL};
    sigemptyset(&children.sa_mask);
    if (sigaction(SIGCHLD, &children, NULL) < 0)
        return 1;
    if (parse(argc, argv) < 0)
        return 1;
    sigemptyset(&signals);
    sigaddset(&signals, SIGUSR1);
    sigaddset(&signals, SIGUSR2);
    if (sigprocmask(SIG_BLOCK, &signals, &original_mask) < 0)
        return 1;
    struct stat statbuf, statbuf2;
    if (lstat(filename, &statbuf) < 0) {
        perror("lstat() error\n");
        return 1;
    }
    if (!(bitset & BIT_r) && ofm == 0) {
        printf("where is ssu_ofm?\nssu_vim error\n");
        return 1;
    }
    if (bitset & BIT_t) {
        struct tm mtime, now;
        time_t rawTime = time(NULL);
        if (localtime_r(&statbuf.st_mtime, &mtime) == NULL ||
            localtime_r(&rawTime, &now) == NULL)
            return 1;
        printf("##[Modification Time]##\n");
        printf("Last Modification time of '%s': [%d-%02d-%02d %02d:%02d:%02d]\n",
               filename, mtime.tm_year + 1900, mtime.tm_mon + 1, mtime.tm_mday,
               mtime.tm_hour, mtime.tm_min, mtime.tm_sec);
        printf("Current time: [%d-%02d-%02d %02d:%02d:%02d]\n",
               now.tm_year + 1900, now.tm_mon + 1, now.tm_mday,
               now.tm_hour, now.tm_min, now.tm_sec);
    }
    if (bitset & BIT_r)
        return run_cat() == 0 ? 0 : 1;
    int should_edit = !!(bitset & BIT_w);
    if (bitset & BIT_rw) {
        if (run_cat() != 0)
            return 1;
        printf("\nWould you like to modify '%s'? (yes/no) : ", filename);
        char buffer[256];
        should_edit = scanf("%255s", buffer) == 1 && strcmp(buffer, "yes") == 0;
    }
    int result = 1;
    if (should_edit && (request_edit() < 0 || edit_file(S_ISREG(statbuf.st_mode)) != 0))
        goto cleanup;
    if (lstat(filename, &statbuf2) < 0) {
        printf("lstat error\n");
        goto cleanup;
    }
    int changed = difftime(statbuf.st_mtime, statbuf2.st_mtime) != 0.0;
    if (bitset & BIT_t) {
        printf("##[Modification Time]##\n");
        printf("%s", changed ? "There was modification.\n" : "There was no modification.\n");
    }
    if ((bitset & BIT_s) && changed) {
        printf("##[File Size]##\n");
        printf("Before modification : %ld(bytes)\n", (long)statbuf.st_size);
        printf("After modification : %ld(bytes)\n", (long)statbuf2.st_size);
    }
    if ((bitset & BIT_d) && changed) {
        printf("##[Compare with Previous File]##\n");
        if (snapshot_fd < 0) {
            /* The file changed while the user declined -rw. Preserve the
             * missing-input diagnostic, but never pass an unrelated literal
             * tempXXXXXX entry to diff or remove it. */
            struct stat entry;
            if (lstat(tempfile, &entry) < 0)
                fprintf(stderr, "diff: %s: %s\n", tempfile, strerror(errno));
            return 0;
        }
        if (!same_entry(snapshot_fd, AT_FDCWD, tempfile)) {
            fprintf(stderr, "diff: %s: %s\n", tempfile, strerror(errno));
            goto cleanup;
        }
        pid_t child = fork();
        if (child < 0) {
            printf("fork() error");
            goto cleanup;
        }
        if (child == 0) {
            sigprocmask(SIG_SETMASK, &original_mask, NULL);
            /* Resolve the operand through the pinned descriptor even if the
             * public name changes after validation. Keep binary diff labels. */
            char path[64];
            snprintf(path, sizeof(path), "/proc/self/fd/%d", snapshot_fd);
            if (fcntl(snapshot_fd, F_SETFD, 0) < 0)
                _exit(127);
            execl("/usr/bin/diff", "diff", "--label", tempfile, path, filename, (char *)NULL);
            perror("execl(diff)");
            _exit(127);
        }
        int status = wait_child(child);
        if (status != 0 && status != 1)
            goto cleanup;
    }
    result = 0;
cleanup:
    if (snapshot_fd >= 0) {
        if (remove_snapshot() < 0)
            result = 1;
        if (close(snapshot_fd) < 0)
            result = 1;
    }
    if (edit_lock >= 0)
        close(edit_lock);
    /* A vanished daemon cannot receive completion. Preserve the edit's
     * own status, including any earlier editor, diff or cleanup failure. */
    if (permission && kill(ofm, SIGUSR2) < 0 && errno != ESRCH)
        result = 1;
    return result;
}
