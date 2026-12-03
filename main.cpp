#include <cerrno>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iomanip>
#include <iostream>
#include <sys/ptrace.h>
#include <sys/types.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

// Added page state so each replacement policy can update the same reference data.
struct Page {
    unsigned long long number;
    unsigned long long references;
    unsigned long long lastUsed;
    unsigned long long loaded;
    bool referenced;
};

// Added shared hit handling; timestamps, counts, and the Clock bit serve the policies.
static bool touchPage(std::vector<Page> &pages, unsigned long long number,
                      unsigned long long &time) {
    time++;
    for (size_t i = 0; i < pages.size(); i++) {
        if (pages[i].number == number) {
            pages[i].references++;
            pages[i].lastUsed = time;
            pages[i].referenced = true;
            return true;
        }
    }
    return false;
}

// New pages start with one reference and their load time for LFU tie-breaking.
static Page newPage(unsigned long long number, unsigned long long time) {
    Page page = {number, 1, time, time, true};
    return page;
}

// FIFO is the starter's first required policy: evict the earliest loaded page.
static bool accessFifo(std::vector<Page> &pages, unsigned long long number,
                       size_t allocation, unsigned long long &time) {
    if (touchPage(pages, number, time)) return false;
    if (pages.size() == allocation) pages.erase(pages.begin());
    pages.push_back(newPage(number, time));
    return true;
}

// LRU adds last-use tracking and replaces the page with the oldest timestamp.
static bool accessLru(std::vector<Page> &pages, unsigned long long number,
                      size_t allocation, unsigned long long &time) {
    if (touchPage(pages, number, time)) return false;
    if (pages.size() == allocation) {
        size_t oldest = 0;
        for (size_t i = 1; i < pages.size(); i++)
            if (pages[i].lastUsed < pages[oldest].lastUsed) oldest = i;
        pages[oldest] = newPage(number, time);
    } else {
        pages.push_back(newPage(number, time));
    }
    return true;
}

// Clock adds a rotating hand and second-chance reference bits.
static bool accessClock(std::vector<Page> &pages, unsigned long long number,
                        size_t allocation, unsigned long long &time, size_t &hand) {
    if (touchPage(pages, number, time)) return false;
    if (pages.size() < allocation) {
        pages.push_back(newPage(number, time));
    } else {
        while (pages[hand].referenced) {
            pages[hand].referenced = false;
            hand = (hand + 1) % pages.size();
        }
        pages[hand] = newPage(number, time);
        hand = (hand + 1) % pages.size();
    }
    return true;
}

// LFU adds reference counts; equal counts evict the page loaded first.
static bool accessLfu(std::vector<Page> &pages, unsigned long long number,
                      size_t allocation, unsigned long long &time) {
    if (touchPage(pages, number, time)) return false;
    if (pages.size() == allocation) {
        size_t leastUsed = 0;
        for (size_t i = 1; i < pages.size(); i++) {
            if (pages[i].references < pages[leastUsed].references ||
                (pages[i].references == pages[leastUsed].references &&
                 pages[i].loaded < pages[leastUsed].loaded))
                leastUsed = i;
        }
        pages[leastUsed] = newPage(number, time);
    } else {
        pages.push_back(newPage(number, time));
    }
    return true;
}

static void usage(const char *name) {
    std::cerr << "Usage: " << name
              << " [-p fifo|lru|clock|lfu] [-n frames] [-v|-q] program [args...]\n";
}

int main(int argc, char *argv[]) {
    // These options replace the hard-coded ls arguments.
    const char *policy = "fifo";
    size_t allocation = 10;
    bool verbose = false;
    bool quiet = false;
    int command = 1;

    while (command < argc) {
        if (std::strcmp(argv[command], "-p") == 0) {
            if (command + 1 >= argc) {
                usage(argv[0]);
                return 2;
            }
            policy = argv[command + 1];
            command += 2;
        } else if (std::strcmp(argv[command], "-n") == 0) {
            if (command + 1 >= argc) {
                usage(argv[0]);
                return 2;
            }
            char *end = nullptr;
            long frames = std::strtol(argv[command + 1], &end, 10);
            if (!end || *end != '\0' || frames <= 0) {
                std::cerr << "Page allocation must be a positive integer.\n";
                return 2;
            }
            allocation = static_cast<size_t>(frames);
            command += 2;
        } else if (std::strcmp(argv[command], "-v") == 0) {
            verbose = true;
            command++;
        } else if (std::strcmp(argv[command], "-q") == 0) {
            quiet = true;
            command++;
        } else {
            break;
        }
    }

    if (command >= argc ||
        (std::strcmp(policy, "fifo") != 0 && std::strcmp(policy, "lru") != 0 &&
         std::strcmp(policy, "clock") != 0 && std::strcmp(policy, "lfu") != 0)) {
        usage(argv[0]);
        return 2;
    }

    // The kernel's page size converts each instruction address to a page number.
    long pageSize = sysconf(_SC_PAGESIZE);
    if (pageSize <= 0) {
        std::perror("sysconf");
        return 1;
    }

    // Keep the starter's fork/ptrace setup, but pass the selected command to execvp.
    pid_t ch_pid = fork();
    if (ch_pid == -1) {
        std::perror("fork");
        return 1;
    }

    if (ch_pid == 0) {
        // Tell parent to trace this process.
        if (ptrace(PTRACE_TRACEME, 0, nullptr, nullptr) == -1) {
            std::perror("ptrace(PTRACE_TRACEME)");
            _exit(127);
        }
        raise(SIGSTOP);
        execvp(argv[command], &argv[command]);
        std::perror("execvp");
        _exit(127);
    }

    int status = 0;
    if (waitpid(ch_pid, &status, 0) == -1) {
        std::perror("waitpid");
        return 1;
    }
    if (!WIFSTOPPED(status)) {
        std::cerr << "Tracee did not stop.\n";
        return 1;
    }

    // The first stop is the child's SIGSTOP; continue to exec, then start tracing at
    // the executable's initial SIGTRAP so vmtrace does not count its own setup code.
    if (ptrace(PTRACE_CONT, ch_pid, nullptr, nullptr) == -1 ||
        waitpid(ch_pid, &status, 0) == -1) {
        std::perror("ptrace or waitpid");
        return 1;
    }

    // Added simulation state shared by the four policy functions.
    std::vector<Page> pages;
    unsigned long long references = 0;
    unsigned long long faults = 0;
    unsigned long long time = 0;
    unsigned long long previousPage = ~0ULL;
    size_t clockHand = 0;
    int deliverSignal = 0;

    // The starter stopped at syscalls; this loop stops after each instruction instead.
    while (WIFSTOPPED(status)) {
        struct user_regs_struct registers;
        if (ptrace(PTRACE_GETREGS, ch_pid, nullptr, &registers) == -1) {
            std::perror("ptrace(PTRACE_GETREGS)");
            break;
        }

        // RIP is the next instruction to execute; divide by page size for its page.
        unsigned long long address = registers.rip;
        unsigned long long page = address / static_cast<unsigned long long>(pageSize);
        bool fault;

        // Count this reference under the policy selected on the command line.
        if (std::strcmp(policy, "fifo") == 0)
            fault = accessFifo(pages, page, allocation, time);
        else if (std::strcmp(policy, "lru") == 0)
            fault = accessLru(pages, page, allocation, time);
        else if (std::strcmp(policy, "clock") == 0)
            fault = accessClock(pages, page, allocation, time, clockHand);
        else
            fault = accessLfu(pages, page, allocation, time);

        references++;
        if (fault) faults++;

        // Default output marks page changes; -v prints all refs and -q only faults.
        if (quiet) {
            if (fault)
                std::printf("Page Fault #%llu at %llx\n", faults, address);
        } else if (verbose || page != previousPage) {
            std::printf("[%llu/%llu] at %llx", references, faults, address);
            if (page != previousPage) std::printf(" Page: %llx", page);
            std::printf("\n");
        }
        previousPage = page;

        // Replace PTRACE_SYSCALL with PTRACE_SINGLESTEP and wait for the next stop.
        if (ptrace(PTRACE_SINGLESTEP, ch_pid, nullptr,
                   reinterpret_cast<void *>(static_cast<std::intptr_t>(deliverSignal))) == -1) {
            if (errno != ESRCH) std::perror("ptrace(PTRACE_SINGLESTEP)");
            break;
        }
        deliverSignal = 0;
        if (waitpid(ch_pid, &status, 0) == -1) {
            if (errno != EINTR) std::perror("waitpid");
            break;
        }
        if (WIFSTOPPED(status) && WSTOPSIG(status) != SIGTRAP)
            deliverSignal = WSTOPSIG(status);
    }

    if (!quiet) std::printf("\n");
    // Added the required final allocation, reference, fault, and percentage summary.
    double percent = references == 0 ? 0.0 : 100.0 * faults / references;
    std::cout << "Page Allocation: " << allocation
              << ", RefCount: " << references
              << ", Page Faults: " << faults
              << " (" << std::fixed << std::setprecision(4) << percent << "%)\n";

    return WIFEXITED(status) ? WEXITSTATUS(status) : 0;
}
