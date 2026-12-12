/* Two different indirect destinations at the same call site. */
typedef unsigned (*operation)(unsigned);

static unsigned plus(unsigned x) { return x + 7; }
static unsigned twice(unsigned x) { return x * 2; }
static operation const operations[] = {plus, twice};

__attribute__((noinline)) static unsigned dispatch(unsigned x, unsigned i) {
    return operations[i & 1](x) + 1;
}

int main(int argc, char **argv) {
    (void)argv;
    unsigned a = dispatch(11, argc - 1);
    unsigned b = dispatch(a, argc);
    return !(a == 19 && b == 39);
}
