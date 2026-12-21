// Run inside sbx vault with superstatic 10.0.0 unpacked as package and minimatch 6.1.6 installed.
const {configMatcher} = require('./package/lib/utils/patterns');
const {i18nContentOptions} = require('./package/lib/utils/i18n');
const glob = [];
for (const pattern of ['/index.html', '/static/*.js', '/**/*.html', '/{a,b}/file', '/page?.txt', '/page[0-9].txt']) {
  for (const path of ['/index.html', '/a/index.html', '/static/app.js', '/static/a/app.js', '/b/file', '/page2.txt', '/pagea.txt'])
    glob.push([pattern, path, configMatcher(path, {glob:pattern})]);
}
// Language, country and combined examples from test/unit/utils/i18n.spec.ts.
const i18n = [];
for (const headers of [{'accept-language':'fr'}, {'x-country-code':'ca'}, {'accept-language':'fr','x-country-code':'ca'}])
  i18n.push([headers, i18nContentOptions('/index.html',{superstatic:{i18n:{root:'/i18n'}}, headers})]);
console.log(JSON.stringify({glob,i18n}));
