/**
 * Hand-off for a PDF dropped on one screen and analyzed on another.
 * Files are not serializable, so they stay out of Redux.
 */

let pendingFile: File | null = null;

export function setPendingFile(file: File | null) {
  pendingFile = file;
}

export function takePendingFile(): File | null {
  const f = pendingFile;
  pendingFile = null;
  return f;
}

export function isPdf(file: File | undefined | null): file is File {
  return !!file && (file.type === 'application/pdf' || file.name.toLowerCase().endsWith('.pdf'));
}
