// Child processes use the test runner's runtime. Only Node needs the TypeScript loader.
export const tsArgs = process.versions.bun ? [] : ['--import', 'tsx'];
