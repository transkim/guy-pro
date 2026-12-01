import fs from 'node:fs';
import pngToIco from 'png-to-ico';
fs.writeFileSync('build/icon.ico', await pngToIco(['build/icon-256.png']));
console.log('build/icon.ico written');
