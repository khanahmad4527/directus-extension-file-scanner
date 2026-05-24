// The kylefarris/clamscan package ships no TypeScript declarations.
// We use it through a runtime-shaped interface declared in src/scanners/clamav.ts,
// so an opaque module declaration is enough to satisfy the type-checker.
declare module 'clamscan';
