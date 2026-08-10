export function createSerializedTaskQueue() {
  let tail = Promise.resolve();

  function waitFor(pending, {
    timeoutMs = 0,
    timeoutMessage = 'Timed out waiting for queued work',
  } = {}) {
    if (!(timeoutMs > 0)) return pending;
    let timer;
    const timeout = new Promise((_, reject) => {
      timer = setTimeout(() => reject(new Error(timeoutMessage)), timeoutMs);
    });
    return Promise.race([pending, timeout]).finally(() => clearTimeout(timer));
  }

  function wait(options) {
    return waitFor(tail, options);
  }

  function enqueue(task, waitOptions) {
    if (typeof task !== 'function') throw new TypeError('Queued task must be a function');
    const previous = tail;
    const ready = waitOptions ? waitFor(previous, waitOptions) : previous;
    const queued = ready.then(task);
    // A caller may stop waiting, but the queue itself must retain the original
    // barrier so later work can never overtake an operation that is still live.
    tail = Promise.allSettled([previous, queued]).then(() => undefined);
    return queued;
  }

  return { enqueue, wait };
}
