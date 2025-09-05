pub trait Storage {
    /// Whether or not the storage is persistent, i.e. it can be restored.
    const PERSISTENT: bool;
}
