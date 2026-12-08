export abstract class Entity<TProps extends object, TId = string> {
  protected readonly props: TProps;
  public readonly id: TId;

  protected constructor(id: TId, props: TProps) {
    this.id = id;
    this.props = props;
  }

  public equals(other?: Entity<TProps, TId>): boolean {
    if (!other) return false;
    if (this === other) return true;
    return this.id === other.id;
  }
}
