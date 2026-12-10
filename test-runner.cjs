// Run the TypeScript-only smoke tests without a platform-specific esbuild binary.
const fs = require("node:fs");
const ts = require("typescript");

require.extensions[".ts"] = (module, filename) => {
  const source = fs.readFileSync(filename, "utf8");
  const { outputText } = ts.transpileModule(source, {
    compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 },
    fileName: filename,
  });
  module._compile(outputText, filename);
};

require(process.argv[2] === "calibrate" ? "./calibrate.ts" : process.argv[2] === "integration" ? "./integration-test.cjs" : "./smoke-test.ts");
