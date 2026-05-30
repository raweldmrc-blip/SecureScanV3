---
name: PDFKit esbuild external
description: pdfkit must be externalized in the api-server esbuild config to avoid runtime crash
---

When pdfkit is bundled by esbuild, its transitive dependency fontkit uses @swc/helpers/cjs/_define_property.cjs at runtime. Since @swc/* is already in the external list (won't be bundled), Node.js can't find it and crashes with MODULE_NOT_FOUND.

**The rule:** Always add "pdfkit" to the `external` array in `artifacts/api-server/build.mjs`.

**Why:** fontkit (pdfkit dep) requires @swc/helpers at runtime via CJS require(). esbuild externalizes @swc/* but it's not an installed dep, so it's not in node_modules. Externalizing pdfkit entirely avoids this by loading it directly from node_modules.

**How to apply:** If any new package causes similar MODULE_NOT_FOUND errors for @swc or other compile-time-only helpers, add it to the external list in build.mjs.
