#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t stopping;
static void stop(int sig) { stopping = sig; }
static void die(const char *what) { perror(what); exit(1); }

static void directory(const char *path) {
    if (mkdir(path, 02770) && errno != EEXIST) die(path);
    int fd = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
    if (fd < 0) die(path);
    struct stat st;
    if (fstat(fd, &st)) die(path);
    if (st.st_uid == geteuid()) {
        if (fchown(fd, (uid_t)-1, getegid()) || fchmod(fd, 02770)) die(path);
    } else if (st.st_gid != getegid() || (st.st_mode & 0770) != 0770) {
        fprintf(stderr, "ips: %s must be writable by PGID %lu (mode 2770)\n",
                path, (unsigned long)getegid());
        exit(1);
    }
    close(fd);
}

static int enabled(void) {
    struct stat st;
    if (!lstat("/data/suricata/enabled", &st)) return S_ISREG(st.st_mode);
    if (errno != ENOENT) die("enabled");
    return 0;
}

static int listener(void) {
    struct sockaddr_un address = { .sun_family = AF_UNIX, .sun_path = "/data/suricata/run/launcher.socket" };
    if (unlink(address.sun_path) && errno != ENOENT) die(address.sun_path);
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0 || bind(fd, (struct sockaddr *)&address, sizeof address) || listen(fd, 16)) die(address.sun_path);
    return fd;
}

static int contacted(int fd) {
    int any = 0, peer;
    while ((peer = accept(fd, NULL, NULL)) >= 0) { close(peer); any = 1; }
    return any;
}

static pid_t suricata(void) {
    pid_t child = fork();
    if (child < 0) die("fork");
    if (child) { fprintf(stderr, "ips: on, starting Suricata\n"); return child; }
    struct rlimit limit = { 16 * 1024 * 1024, 16 * 1024 * 1024 };
    if (setrlimit(RLIMIT_FSIZE, &limit)) die("setrlimit");
    signal(SIGXFSZ, SIG_IGN);
    execl("/usr/bin/suricata", "suricata", "-c", "/etc/npc/suricata/suricata.yaml",
            "--af-packet=eth0", (char *)NULL);
    die("suricata");
    return -1;
}

static void rotate(pid_t child) {
    struct stat st;
    if (lstat("/data/suricata/log/fast.log", &st)) {
        if (errno == ENOENT) return;
        kill(child, SIGTERM);
        die("stat fast.log");
    }
    if (!S_ISREG(st.st_mode)) { kill(child, SIGTERM); die("fast.log is not regular"); }
    if (st.st_size < 8 * 1024 * 1024) return;
    if (rename("/data/suricata/log/fast.log", "/data/suricata/log/fast.log.1")) {
        kill(child, SIGTERM);
        die("rotate fast.log");
    }
    if (kill(child, SIGHUP) && errno != ESRCH) die("reopen fast.log");
    fprintf(stderr, "ips: rotated fast.log (one backup retained)\n");
}

int main(void) {
    umask(0007);
    directory("/data/suricata");
    directory("/data/suricata/rules");
    directory("/data/suricata/log");
    directory("/data/suricata/run");
    struct sigaction sa = { .sa_handler = stop };
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGTERM, &sa, NULL) || sigaction(SIGINT, &sa, NULL)) die("sigaction");
    int control = listener(), waiting = 0;
    pid_t child = 0;
    if (!enabled()) fprintf(stderr, "ips: off, waiting to be turned on in the admin UI\n");
    for (;;) {
        int wanted = !stopping && enabled();
        if (child) {
            int status;
            pid_t result = waitpid(child, &status, WNOHANG);
            if (result < 0 && errno != EINTR) die("waitpid");
            if (result == child) {
                if (!waiting || stopping) return WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
                child = 0;
                fprintf(stderr, "ips: off, Suricata stopped\n");
            } else if (waiting) {
                if (!--waiting && kill(child, SIGKILL) && errno != ESRCH) die("kill Suricata");
                if (!waiting) waiting = 1;
            } else if (!wanted) {
                if (kill(child, SIGTERM) && errno != ESRCH) die("signal Suricata");
                waiting = 30;
            } else rotate(child);
        }
        if (!child) {
            waiting = 0;
            if (stopping) return 0;
            if (wanted) child = suricata();
        }
        if (contacted(control) && !if_nametoindex("eth0")) {
            fprintf(stderr, "ips: the npc container was restarted, joining its new network\n");
            return 1;
        }
        struct timespec pause = { 1, 0 };
        nanosleep(&pause, NULL);
    }
}
