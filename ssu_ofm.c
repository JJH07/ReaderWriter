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
#include <pwd.h>
#include <time.h>
#include <errno.h>
#include <limits.h>
#include <ctype.h>

#define BIT_l 1
#define BIT_t 2
#define BIT_n 4
#define BIT_p 8
#define BIT_id 16
#define FIFO "./tmp/fifo"

static char *filename, *directory, logPath[512] = "./ssu_log.txt";
static int bitset, queuesize = 16;
static pid_t *queue, owner;
static int front, tail, q_cnt, fifofd = -1, edit_lock = -1;

static void timestamp(void)
{
    time_t seconds = time(NULL);
    struct tm value;
    if (localtime_r(&seconds, &value) != NULL)
        printf("[%d-%02d-%02d %02d:%02d:%02d] ", value.tm_year + 1900,
               value.tm_mon + 1, value.tm_mday, value.tm_hour, value.tm_min, value.tm_sec);
}

/* Preserve mkdir diagnostics on rejected -p paths without creating anything.
 * Never use this probe to authorize a subsequent mkdir. */
static int probe_log_directory(const char *dir)
{
    char path[PATH_MAX];
    size_t length = strlen(dir);
    if (length >= sizeof(path)) {
        errno = ENAMETOOLONG;
        return -1;
    }
    while (length > 1 && dir[length - 1] == '/')
        --length;
    memcpy(path, dir, length);
    path[length] = '\0';

    /* mkdir treats an existing final entry, even a dangling link, as EEXIST. */
    struct stat info;
    if (lstat(path, &info) == 0)
        return 0;
    if (errno != ENOENT)
        return -1;

    /* Distinguish a missing leaf from a missing or inaccessible parent. */
    char *slash = strrchr(path, '/');
    if (slash != NULL)
        slash[1] = '\0';
    return faccessat(AT_FDCWD, slash ? path : ".", W_OK | X_OK, AT_EACCESS);
}

static int invalid_option(int error)
{
    errno = error;
    perror("Invalid Daemon Option\n");
    return -1;
}

static int parse(int argc, char **argv)
{
    /* The original syntax errors reported success unless an earlier
     * mkdir had encountered an existing directory. Keep newer bounds
     * checks separate from these legacy diagnostics. */
    int option_errno = 0;
    if (argc < 2)
        return invalid_option(EINVAL);
    filename = argv[1];
    for (int i = 2; i < argc; ++i) {
        if (strcmp(argv[i], "-l") == 0)
            bitset |= BIT_l;
        else if (strcmp(argv[i], "-t") == 0)
            bitset |= BIT_t;
        else if (strcmp(argv[i], "-id") == 0)
            bitset |= BIT_id;
        else if (strcmp(argv[i], "-n") == 0) {
            if (++i >= argc)
                return invalid_option(option_errno);
            char *end;
            errno = 0;
            long count = strtol(argv[i], &end, 10);
            if (errno || end == argv[i] || count < 0 || count > INT_MAX)
                return invalid_option(EINVAL);
            /* Accept padding around the number, but not a partial number. */
            while (isspace((unsigned char)*end))
                ++end;
            if (*end)
                return invalid_option(EINVAL);
            queuesize = (int)count;
            bitset |= BIT_n;
        } else if (strcmp(argv[i], "-p") == 0) {
            if (++i >= argc)
                return invalid_option(option_errno);
            directory = argv[i];
            bitset |= BIT_p;
            int count = snprintf(logPath, sizeof(logPath), "./%s/ssu_log.txt", directory);
            if (count < 0)
                return invalid_option(EINVAL);
            int too_long = (size_t)count >= sizeof(logPath);
            int status = too_long ? probe_log_directory(directory) : mkdir(directory, 0777);
            if (status < 0 && errno != EEXIST) {
                perror("mkdir");
                return -1;
            }
            if (too_long)
                return invalid_option(EINVAL);
            if (status < 0)
                option_errno = EEXIST;
        } else {
            return invalid_option(option_errno);
        }
    }
    return 0;
}

static int alive(pid_t pid)
{
    if (pid <= 0 || (kill(pid, 0) < 0 && errno == ESRCH))
        return 0;
    /* kill(pid, 0) also succeeds for zombies; they cannot complete a request. */
    char path[64], buffer[4096];
    snprintf(path, sizeof(path), "/proc/%ld/stat", (long)pid);
    FILE *stream = fopen(path, "r");
    if (stream != NULL) {
        if (fgets(buffer, sizeof(buffer), stream) != NULL) {
            char *end = strrchr(buffer, ')');
            if (end != NULL && end[1] == ' ' && end[2] == 'Z') {
                fclose(stream);
                return 0;
            }
        }
        fclose(stream);
    }
    return 1;
}

static void prune_queue(void)
{
    int remaining = q_cnt;
    for (int i = 0; i < remaining; ++i) {
        pid_t pid = queue[front];
        front = (front + 1) % queuesize;
        --q_cnt;
        if (alive(pid)) {
            queue[tail] = pid;
            tail = (tail + 1) % queuesize;
            ++q_cnt;
        }
    }
}

static void next_owner(void)
{
    while (owner == 0 && q_cnt > 0) {
        pid_t pid = queue[front];
        front = (front + 1) % queuesize;
        --q_cnt;
        if (alive(pid) && kill(pid, SIGUSR1) == 0)
            owner = pid;
    }
}

/* The previous daemon may have stopped partway through its last record. */
static int check_log_tail = 1;

static void begin_log_record(void)
{
    /* Preserve bytes already appended on a short write, but keep the next
     * record on its own line. Never truncate an externally writable log. */
    if (check_log_tail) {
        struct stat info;
        char last;
        if (fstat(STDOUT_FILENO, &info) == 0 && S_ISREG(info.st_mode) &&
            info.st_size > 0 && pread(STDOUT_FILENO, &last, 1, info.st_size - 1) == 1 &&
            last != '\n')
            putchar('\n');
        check_log_tail = 0;
    }
    if (bitset & BIT_t)
        timestamp();
}

static int flush_log(void)
{
    /* Line-buffered writes can fail before fflush. Don't let the error
     * indicator from one record suppress later successful backups. */
    if (fflush(stdout) == 0 && !ferror(stdout))
        return 0;
    check_log_tail = 1;
    clearerr(stdout);
    return -1;
}

static int log_path_matches(const struct stat *log)
{
    struct stat named;
    return stat(logPath, &named) == 0 &&
           log->st_dev == named.st_dev && log->st_ino == named.st_ino;
}

static void copy_log(void)
{
    /* Keep writing the original log, but skip backups while its path is
     * missing or refers to another file. Never open a replacement FIFO. */
    struct stat log;
    if (fstat(STDOUT_FILENO, &log) < 0 || !S_ISREG(log.st_mode) || !log_path_matches(&log))
        return;

    /* Keep room for the longer backup basename for every accepted logPath. */
    char newLog[sizeof(logPath) + sizeof("[0000-00-00 00:00:00]") - sizeof("ssu_log.txt")];
    struct tm value;
    time_t seconds = time(NULL);
    if (localtime_r(&seconds, &value) == NULL)
        return;
    int count;
    if (bitset & BIT_p)
        count = snprintf(newLog, sizeof(newLog), "./%s/[%d-%02d-%02d %02d:%02d:%02d]",
                         directory, value.tm_year + 1900, value.tm_mon + 1,
                         value.tm_mday, value.tm_hour, value.tm_min, value.tm_sec);
    else
        count = snprintf(newLog, sizeof(newLog), "[%d-%02d-%02d %02d:%02d:%02d]",
                         value.tm_year + 1900, value.tm_mon + 1,
                         value.tm_mday, value.tm_hour, value.tm_min, value.tm_sec);
    if (count < 0 || (size_t)count >= sizeof(newLog))
        return;

    /* A failed cp must not truncate an earlier backup from the same second. */
    struct stat info;
    if (lstat(newLog, &info) == 0) {
        if (!S_ISREG(info.st_mode) || faccessat(AT_FDCWD, newLog, W_OK, AT_EACCESS) < 0)
            return;
    } else if (errno == ENOENT) {
        info = log;
    } else {
        return;
    }
    char temporary[sizeof(newLog)];
    count = snprintf(temporary, sizeof(temporary), "./%s/.ssu_log.XXXXXX",
                     (bitset & BIT_p) ? directory : ".");
    if (count < 0 || (size_t)count >= sizeof(temporary))
        return;
    int fd = mkstemp(temporary);
    if (fd < 0)
        return;
    pid_t child = fork();
    if (child == 0) {
        /* Pin both operands in the child. cp reopens the log at offset zero
         * through /proc, even if the public path changes after stat. */
        if (dup2(STDOUT_FILENO, STDIN_FILENO) < 0 || dup2(fd, STDOUT_FILENO) < 0)
            _exit(127);
        close(fd);
        execl("/bin/cp", "cp", "/proc/self/fd/0", "/proc/self/fd/1", (char *)NULL);
        _exit(127);
    }
    int status;
    pid_t waited = -1;
    if (child > 0) {
        do {
            waited = waitpid(child, &status, 0);
        } while (waited < 0 && errno == EINTR);
    }
    struct stat opened, named;
    if (fstat(fd, &opened) < 0 || lstat(temporary, &named) < 0 ||
        opened.st_dev != named.st_dev || opened.st_ino != named.st_ino) {
        close(fd);
        return;
    }
    int copied = waited > 0 && WIFEXITED(status) && WEXITSTATUS(status) == 0 &&
                 fchmod(fd, info.st_mode & 0777) == 0;
    if (close(fd) < 0 || !copied || !log_path_matches(&log) || rename(temporary, newLog) < 0)
        unlink(temporary);
}

static void completed(pid_t pid)
{
    begin_log_record();
    printf("Finished Process ID : %d\n", pid);
    if (flush_log() == 0 && (bitset & BIT_l))
        copy_log();
    owner = 0;
    next_owner();
}

static int setup_fifo(void)
{
    struct stat info;
    if (mkdir("tmp", 0777) < 0 && errno != EEXIST)
        return -1;
    if (lstat("tmp", &info) < 0 || !S_ISDIR(info.st_mode))
        return -1;
    if (mkfifo(FIFO, 0666) < 0 && errno != EEXIST)
        return -1;
    if (lstat(FIFO, &info) < 0 || !S_ISFIFO(info.st_mode)) {
        errno = EINVAL;
        return -1;
    }
    fifofd = open(FIFO, O_RDWR | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW);
    if (fifofd < 0 || fstat(fifofd, &info) < 0)
        return -1;
    /* The path may have changed since lstat: validate the opened object too. */
    if (!S_ISFIFO(info.st_mode)) {
        errno = EINVAL;
        return -1;
    }
    /* fcntl lock is distinct from the clients' flock request mutex on Linux. */
    struct flock lock = {.l_type = F_WRLCK, .l_whence = SEEK_SET};
    if (fcntl(fifofd, F_SETLK, &lock) < 0)
        return -1;
    edit_lock = open("tmp", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    return edit_lock < 0 ? -1 : 0;
}

static ssize_t peek_request(char *buffer, size_t size)
{
    /* Inspect a full-queue request without consuming its FIFO bytes. The
     * sender keeps its existing writer lock until we actually consume them. */
    int preview[2];
    if (pipe2(preview, O_NONBLOCK | O_CLOEXEC) < 0)
        return -1;
    ssize_t count = tee(fifofd, preview[1], size, SPLICE_F_NONBLOCK);
    if (count > 0)
        count = read(preview[0], buffer, (size_t)count);
    int saved_errno = errno;
    close(preview[0]);
    close(preview[1]);
    errno = saved_errno;
    return count;
}

static void serve(const sigset_t *signals)
{
    siginfo_t pending = {0};
    int have_pending = 0;
    for (;;) {
        prune_queue();
        if (owner != 0 && !alive(owner) && flock(edit_lock, LOCK_EX | LOCK_NB) == 0) {
            flock(edit_lock, LOCK_UN);
            completed(owner);
        }
        next_owner();
        if (!have_pending && flock(fifofd, LOCK_EX | LOCK_NB) == 0) {
            /* No live writer can be awaiting consumption while we hold this
             * lock. A dead writer may have sent SIGUSR1 before releasing it;
             * discard that notice together with its bytes, before a successor
             * can write. Otherwise the old sender can consume the new name. */
            sigset_t requests;
            sigemptyset(&requests);
            sigaddset(&requests, SIGUSR1);
            struct timespec immediate = {0};
            int notice;
            do {
                notice = sigtimedwait(&requests, NULL, &immediate);
            } while (notice == SIGUSR1 || (notice < 0 && errno == EINTR));
            char stale[4096];
            while (read(fifofd, stale, sizeof(stale)) > 0) {}
            flock(fifofd, LOCK_UN);
        }
        int consume_request = have_pending &&
            (!alive(pending.si_pid) || owner == 0 || q_cnt < queuesize);
        if (have_pending && !consume_request) {
            /* An invalid filename needs no queue slot: reject it even while
             * the queue is full, retaining backpressure for valid requests. */
            char preview[4097];
            ssize_t count = peek_request(preview, sizeof(preview) - 1);
            if (count > 0) {
                preview[count] = '\0';
                consume_request = strcmp(preview, filename) != 0;
            }
        }
        if (consume_request) {
            /* Writers serialize write+signal until these bytes are consumed. */
            char buffer[4097];
            ssize_t count = read(fifofd, buffer, sizeof(buffer) - 1);
            if (count < 0 && errno == EINTR)
                continue;
            if (count > 0) {
                buffer[count] = '\0';
                if (alive(pending.si_pid)) {
                    if (strcmp(buffer, filename) != 0) {
                        kill(pending.si_pid, SIGUSR2);
                    } else {
                        begin_log_record();
                        printf("Requested Process ID : %d, Requested Filename : %s\n",
                               pending.si_pid, buffer);
                        if ((bitset & BIT_id) && !ferror(stdout)) {
                            struct passwd *data = getpwuid(pending.si_uid);
                            if (data != NULL)
                                printf("User : %s, UID : %d, GID : %d\n", data->pw_name,
                                       data->pw_uid, data->pw_gid);
                        }
                        flush_log();
                        if (owner == 0) {
                            if (kill(pending.si_pid, SIGUSR1) == 0)
                                owner = pending.si_pid;
                        } else {
                            queue[tail] = pending.si_pid;
                            tail = (tail + 1) % queuesize;
                            ++q_cnt;
                        }
                    }
                }
            }
            have_pending = 0;
        }
        struct timespec interval = {.tv_sec = 1};
        siginfo_t info;
        int signo = sigtimedwait(signals, &info, &interval);
        if (signo == SIGUSR1 && !have_pending) {
            pending = info;
            have_pending = 1;
        } else if (signo == SIGUSR2 && info.si_pid == owner && owner != 0) {
            completed(owner);
        } else if (signo < 0 && errno != EINTR && errno != EAGAIN) {
            perror("sigtimedwait");
            return;
        }
    }
}

static int ssu_daemon_init(void)
{
    sigset_t signals;
    sigemptyset(&signals);
    sigaddset(&signals, SIGUSR1);
    sigaddset(&signals, SIGUSR2);
    if (sigprocmask(SIG_BLOCK, &signals, NULL) < 0)
        return -1;
    queue = calloc((size_t)(queuesize ? queuesize : 1), sizeof(*queue));
    if (queue == NULL)
        return -1;
    int ready[2];
    if (pipe2(ready, O_CLOEXEC) < 0) {
        free(queue);
        return -1;
    }
    /* Standard streams may be closed on entry. Keep the child's readiness
     * writer outside 0..2 before redirecting those descriptors to /dev/null. */
    if (ready[1] <= STDERR_FILENO) {
        int fd = fcntl(ready[1], F_DUPFD_CLOEXEC, STDERR_FILENO + 1);
        if (fd < 0) {
            close(ready[0]);
            close(ready[1]);
            free(queue);
            return -1;
        }
        close(ready[1]);
        ready[1] = fd;
    }
    fflush(NULL);
    pid_t child = fork();
    if (child < 0) {
        close(ready[0]);
        close(ready[1]);
        free(queue);
        return -1;
    }
    if (child != 0) {
        close(ready[1]);
        char status = 0;
        ssize_t count;
        do {
            count = read(ready[0], &status, 1);
        } while (count < 0 && errno == EINTR);
        close(ready[0]);
        free(queue);
        return count == 1 && status == '1' ? 0 : -1;
    }
    close(ready[0]);
    if (setsid() < 0)
        _exit(1);
    signal(SIGTTIN, SIG_IGN);
    signal(SIGTTOU, SIG_IGN);
    signal(SIGTSTP, SIG_IGN);
    /* An inherited SIG_IGN would discard cp's status before waitpid. */
    if ((bitset & BIT_l) && signal(SIGCHLD, SIG_DFL) == SIG_ERR)
        _exit(1);
    /* A log file size limit must fail the write, not kill the queue. */
    if (signal(SIGXFSZ, SIG_IGN) == SIG_ERR)
        _exit(1);
    for (int fd = 0; fd < getdtablesize(); ++fd)
        if (fd != ready[1])
            close(fd);
    umask(0);
    int nullfd = open("/dev/null", O_RDWR);
    if (nullfd < 0)
        _exit(1);
    for (int fd = 0; fd < 3; ++fd)
        if (dup2(nullfd, fd) < 0)
            _exit(1);
    if (nullfd > 2)
        close(nullfd);
    int logfd = open(logPath, O_RDWR | O_CREAT | O_APPEND | O_CLOEXEC, 0777);
    struct stat log;
    if (logfd < 0 || fstat(logfd, &log) < 0)
        _exit(1);
    /* A full log pipe must not stall the ready handshake or the edit queue.
     * Keep normal FIFO output and let flush_log handle a failed write. */
    if (S_ISFIFO(log.st_mode)) {
        int flags = fcntl(logfd, F_GETFL);
        if (flags < 0 || fcntl(logfd, F_SETFL, flags | O_NONBLOCK) < 0)
            _exit(1);
    }
    if (dup2(logfd, STDOUT_FILENO) < 0)
        _exit(1);
    if (logfd != STDOUT_FILENO)
        close(logfd);
    setvbuf(stdout, NULL, _IOLBF, 0);
    /* The launcher's stdout may have failed before this log was opened. */
    clearerr(stdout);
    if (setup_fifo() < 0)
        _exit(1);
    begin_log_record();
    printf("<<Daemon Process Initialized with pid : %d>>\n", getpid());
    printf("Initialized with Default Value : %d\n", queuesize);
    if (flush_log() < 0)
        _exit(1);
    if (write(ready[1], "1", 1) != 1)
        _exit(1);
    close(ready[1]);
    serve(&signals);
    close(edit_lock);
    close(fifofd);
    free(queue);
    return -1;
}

int main(int argc, char **argv)
{
    if (parse(argc, argv) < 0)
        return 1;
    printf("Daemon Process Initialization\n");
    if (ssu_daemon_init() < 0) {
        fprintf(stderr, "ssu_daemon_init failed\n");
        return 1;
    }
    return 0;
}
