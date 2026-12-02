// A small x86-64 Linux ELF for the integration tests in idalib/tests, for which IDA
// reports the OS type OSTYPE_UNIX.
//
// Build: cc -O0 -o sample.elf sample_elf.c

int main(int argc, char **argv) {
    (void)argv;
    return argc;
}
