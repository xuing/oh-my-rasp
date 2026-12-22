import { readStored, writeStored } from "@/lib/storage";

const key = "ohmyrasp.app";

export const readLastApp = () => readStored(key);
export const writeLastApp = (appId: string) => writeStored(key, appId);
