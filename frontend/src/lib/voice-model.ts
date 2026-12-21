export function resolveVoiceFallbackModels(
  voiceModel: string,
  localModel: string,
  selectedModel: string,
  availableModelIds: readonly string[],
  allowCloud: boolean,
): string[] {
  if (voiceModel === localModel || !allowCloud) {
    return availableModelIds.includes(localModel) ? [localModel] : [];
  }

  const available = new Set(availableModelIds);
  return [...new Set([selectedModel, ...availableModelIds])]
    .filter((model) => model && available.has(model))
    .slice(0, 3);
}

export function isModelTermsRequiredError(error: unknown): boolean {
  return error instanceof Error && /model_terms_required/i.test(error.message);
}
