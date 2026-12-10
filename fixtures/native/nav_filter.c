#ifndef NAV_VARIANT
#define NAV_VARIANT 1
#endif

/* Navigation filter component packed into the shared bench container.
 * The same source is rebuilt with NAV_VARIANT=9 to produce the
 * same-structure / same-name look-alike container used by the revision
 * re-verification scenario. */
__attribute__((noinline)) unsigned nav_filter_step(unsigned reading) {
    unsigned residue = reading ^ (0x51u * NAV_VARIANT);
    return (residue * 17u + reading) % 1009u;
}

__attribute__((noinline)) unsigned component_tick(unsigned reading) {
    return nav_filter_step(reading + 1u) % 997u;
}
