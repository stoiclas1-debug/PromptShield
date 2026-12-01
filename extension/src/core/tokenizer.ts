export interface LocalEncoder {
  encode(text: string): number[];
}

let encoderPromise: Promise<LocalEncoder> | undefined;

/** Load the lite tokenizer engine and only the selected o200k_base ranks locally. */
export function loadO200kEncoder(): Promise<LocalEncoder> {
  if (!encoderPromise) {
    encoderPromise = Promise.all([
      import("js-tiktoken/lite"),
      import("js-tiktoken/ranks/o200k_base"),
    ])
      .then(([lite, ranks]) => new lite.Tiktoken(ranks.default))
      .catch((error: unknown) => {
        encoderPromise = undefined;
        throw error;
      });
  }
  return encoderPromise;
}

export function countWithEncoder(encoder: LocalEncoder, text: string): number {
  return encoder.encode(text).length;
}
