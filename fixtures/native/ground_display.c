#ifndef GROUND_VARIANT
#define GROUND_VARIANT 1
#endif

/* Ground state display component packed into the same read-only bench
 * container as the navigation filter. It exports the same component_tick
 * name at its own link layout; byte-range attribution keeps the two
 * identities apart. */
__attribute__((noinline)) unsigned ground_display_render(unsigned reading) {
    unsigned hue = reading ^ (0x23u * GROUND_VARIANT);
    return (hue * 29u + reading) % 2017u;
}

__attribute__((noinline)) unsigned component_tick(unsigned reading) {
    return ground_display_render(reading + 2u) % 991u;
}
