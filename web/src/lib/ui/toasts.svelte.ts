class Toasts {
  message = $state<string | null>(null);
  #timer: ReturnType<typeof setTimeout> | null = null;

  show(message: string, ms = 2600): void {
    this.message = message;
    if (this.#timer) clearTimeout(this.#timer);
    this.#timer = setTimeout(() => (this.message = null), ms);
  }
}

export const toast = new Toasts();
