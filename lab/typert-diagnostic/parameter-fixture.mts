class ParameterProperty {
  constructor(public readonly base: number) {}
  compute(): number { return this.base + 1 }
}
if (new ParameterProperty(41).compute() !== 42) throw new Error('PARAMETER_ORACLE');
const mark = (globalThis as Record<symbol, ((event: string) => void) | undefined>)[Symbol.for('public.typert.diagnostic.v1')];
if (mark) mark('TS_EVALUATED');
else process.stdout.write('PUBLIC_NATIVE_PARAMETER_FIXTURE_V1:42\n');
export {};
