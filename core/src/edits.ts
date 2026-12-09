import { z } from "zod";

/** A whole-file write. `content: null` deletes the file. Whole files keep patches trivially applicable. */
export const FileEdit = z.object({
  path: z.string(),
  content: z.string().nullable(),
});
export type FileEdit = z.infer<typeof FileEdit>;
