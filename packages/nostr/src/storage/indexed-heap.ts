/** Indexed binary max-heap: O(log n) update/delete by key and O(1) peek. */
export class IndexedHeap<K, P> {
  readonly #compare: (a: P, b: P) => number;
  readonly #keys: K[] = [];
  readonly #priorities: P[] = [];
  readonly #positions = new Map<K, number>();

  constructor(compare: (a: P, b: P) => number) {
    this.#compare = compare;
  }

  get size(): number {
    return this.#keys.length;
  }

  clear(): void {
    this.#keys.length = 0;
    this.#priorities.length = 0;
    this.#positions.clear();
  }

  peek(): K | undefined {
    return this.#keys[0];
  }

  peekPriority(): P | undefined {
    return this.#priorities[0];
  }

  set(key: K, priority: P): void {
    const existing = this.#positions.get(key);
    if (existing === undefined) {
      this.#keys.push(key);
      this.#priorities.push(priority);
      this.#positions.set(key, this.#keys.length - 1);
      this.#siftUp(this.#keys.length - 1);
      return;
    }
    this.#priorities[existing] = priority;
    this.#siftUp(existing);
    this.#siftDown(this.#positions.get(key) ?? existing);
  }

  delete(key: K): void {
    const index = this.#positions.get(key);
    if (index === undefined) {
      return;
    }
    const lastKey = this.#keys.pop();
    const lastPriority = this.#priorities.pop();
    this.#positions.delete(key);
    if (index >= this.#keys.length || lastKey === undefined || lastPriority === undefined) {
      return;
    }
    this.#keys[index] = lastKey;
    this.#priorities[index] = lastPriority;
    this.#positions.set(lastKey, index);
    this.#siftUp(index);
    this.#siftDown(this.#positions.get(lastKey) ?? index);
  }

  #higher(a: number, b: number): boolean {
    const pa = this.#priorities[a];
    const pb = this.#priorities[b];
    return pa !== undefined && pb !== undefined && this.#compare(pa, pb) > 0;
  }

  #swap(a: number, b: number): void {
    const keyA = this.#keys[a];
    const keyB = this.#keys[b];
    const priorityA = this.#priorities[a];
    const priorityB = this.#priorities[b];
    if (
      keyA === undefined ||
      keyB === undefined ||
      priorityA === undefined ||
      priorityB === undefined
    ) {
      return;
    }
    this.#keys[a] = keyB;
    this.#keys[b] = keyA;
    this.#priorities[a] = priorityB;
    this.#priorities[b] = priorityA;
    this.#positions.set(keyA, b);
    this.#positions.set(keyB, a);
  }

  #siftUp(start: number): void {
    let child = start;
    while (child > 0) {
      const parent = Math.floor((child - 1) / 2);
      if (!this.#higher(child, parent)) {
        return;
      }
      this.#swap(child, parent);
      child = parent;
    }
  }

  #siftDown(start: number): void {
    let parent = start;
    for (;;) {
      const left = 2 * parent + 1;
      const right = left + 1;
      let best = parent;
      if (left < this.#keys.length && this.#higher(left, best)) {
        best = left;
      }
      if (right < this.#keys.length && this.#higher(right, best)) {
        best = right;
      }
      if (best === parent) {
        return;
      }
      this.#swap(parent, best);
      parent = best;
    }
  }
}
