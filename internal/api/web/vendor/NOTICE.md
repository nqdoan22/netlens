# Third-party code in this folder

`preact-htm.js` is `preact/standalone.module.js` from the npm package
[`htm`](https://www.npmjs.com/package/htm) **3.1.1** (unmodified). It bundles:

- **htm** — Apache License 2.0, Copyright Jason Miller (full text in `LICENSE.htm`)
- **Preact** 10.x — MIT License, Copyright (c) 2015-present Jason Miller and contributors

MIT License (Preact): Permission is hereby granted, free of charge, to any
person obtaining a copy of this software and associated documentation files
(the "Software"), to deal in the Software without restriction, including
without limitation the rights to use, copy, modify, merge, publish, distribute,
sublicense, and/or sell copies of the Software, and to permit persons to whom
the Software is furnished to do so, subject to the following conditions: The
above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software. THE SOFTWARE IS PROVIDED "AS
IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT
LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE
AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE
LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF
CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE
SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

To update: `npm pack htm@<version>`, extract it and copy
`package/preact/standalone.module.js` over `preact-htm.js`.
