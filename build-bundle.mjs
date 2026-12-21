// AI-assisted. Build the same interpreted validators as the unbundled CLI, without embedding an unused JIT compiler.
import { readFile, writeFile } from "node:fs/promises";
import { dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { build } from "esbuild";
import { buildReader } from "./scripts/build-reader.mjs";

const zodCore = fileURLToPath(import.meta.resolve("zod/v4/core"));
const interpretedObjects = {
  name: "zod-interpreted-objects",
  setup(builder) {
    builder.onLoad({ filter: /[/\\]v4[/\\]core[/\\]index\.js$/ }, async ({ path }) => {
      if (path !== zodCore) return;
      // Zod Classic, nesne kurucusunu kendi core barrel'ından ister. Açık
      // yeniden dışa aktarma, orijinal export * üzerinde öncelik alır ve Zod'un gerçek
      // üretmeyen ayrıştırıcısını seçer (Mini de kullanır). Kurulu paketlere dokunulmaz.
      return { loader: "js", resolveDir: dirname(path), watchFiles: [path], contents:
        (await readFile(path, "utf8")) + '\nexport { $ZodObject as $ZodObjectJIT } from "./schemas.js";\n' };
    });
  },
};

const { metafile } = await build({
  entryPoints: { index: "src/index.ts", "search-worker": "src/search-worker.ts", "workspace-bridge": "src/workspace-bridge.ts" },
  outdir: "bundle", bundle: true, platform: "node", format: "esm", target: "node20", minify: false, sourcemap: false, legalComments: "none",
  banner: { js: "import { createRequire as __cr } from 'node:module'; const require = __cr(import.meta.url);" },
  plugins: [interpretedObjects], metafile: true,
});
// Gerçekte ne üretildiği denetlenir (yalnızca tree shaking için içe aktarılanlar değil). Bağımlılık
// güncellemesinin derleme zamanı veya isteğe bağlı çalışma zamanı modüllerini pakete eklemesi gözden geçirilmelidir.
const unnecessary = ["/zod/v4/core/doc.js", "/zod/v4/core/compile.js", "/@hono/node-server/"];
for (const output of Object.values(metafile.outputs)) {
  for (const [file, { bytesInOutput }] of Object.entries(output.inputs)) {
    if (bytesInOutput && unnecessary.some(part => file.replaceAll("\\", "/").includes(part)))
      throw new Error(`hardtools çalışma zamanında beklenmeyen bağımlılık: ${file}`);
  }
}
// Boş SSE data satırındaki sondaki boşluk protokol için gereklidir. \\x20 aynı çalışma
// zamanı boşluk baytını üretir; kaçışlı yazım git diff --check'in boşluğu işaretlemesini önler.
const bundleIndex = new URL("./bundle/index.js", import.meta.url);
const bundledCode = await readFile(bundleIndex, "utf8");
const escapedSseSpace = bundledCode.replaceAll(/data: \n/g, "data:\\x20\n");
if (escapedSseSpace !== bundledCode) await writeFile(bundleIndex, escapedSseSpace);
await buildReader();
