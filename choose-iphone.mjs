import fs from "node:fs";
const devices = JSON.parse(fs.readFileSync(process.argv[2], "utf8")).devices;
const runtimes = Object.keys(devices).filter(name => name.includes(".iOS-"))
  .sort((a, b) => b.localeCompare(a, "en", { numeric: true }));
for (const runtime of runtimes) {
  const iphone = devices[runtime].find(item => item.isAvailable && item.deviceTypeIdentifier?.includes(".iPhone-"));
  if (!iphone) continue;
  console.log(runtime, iphone.deviceTypeIdentifier);
  process.exit(0);
}
throw new Error("No available iPhone simulator. Install an iOS simulator runtime in Xcode.");
