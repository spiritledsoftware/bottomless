//! Shared integration-test helpers.

/// Generate pass-through `RemoteStore` methods delegating to `self.$inner` while allowing a
/// test wrapper to supply custom method bodies as trailing items. Include `profile` in the
/// method list to override `profile()`.
macro_rules! delegate_remote_store {
    ($ty:ty, $inner:ident, [$($m:ident),*], profile $p:ident, $($extra:item),* $(,)?) => {
        delegate_remote_store!(@munch $ty, $inner, [$($m),*], [
            fn profile(&self) -> BackendProfile {
                self.$p
            }
        ], seen, $($extra),*);
    };
    ($ty:ty, $inner:ident, [$($m:ident),*], $($extra:item),* $(,)?) => {
        delegate_remote_store!(@munch $ty, $inner, [$($m),*], [], unseen, $($extra),*);
    };
    (@munch $ty:ty, $inner:ident, [profile $(,$rest:ident)*], [$($acc:tt)*], $_:tt, $($extra:item),* $(,)?) => {
        delegate_remote_store!(@munch $ty, $inner, [$($rest),*], [
            $($acc)*
            fn profile(&self) -> BackendProfile {
                self.$inner.profile()
            }
        ], seen, $($extra),*);
    };
    (@munch $ty:ty, $inner:ident, [create_dir $(,$rest:ident)*], [$($acc:tt)*], $s:tt, $($extra:item),* $(,)?) => {
        delegate_remote_store!(@munch $ty, $inner, [$($rest),*], [
            $($acc)*
            async fn create_dir(&self, path: &str) -> Result<(), RemoteError> {
                self.$inner.create_dir(path).await
            }
        ], $s, $($extra),*);
    };
    (@munch $ty:ty, $inner:ident, [put $(,$rest:ident)*], [$($acc:tt)*], $s:tt, $($extra:item),* $(,)?) => {
        delegate_remote_store!(@munch $ty, $inner, [$($rest),*], [
            $($acc)*
            async fn put(&self, path: &str, data: Vec<u8>) -> Result<(), RemoteError> {
                self.$inner.put(path, data).await
            }
        ], $s, $($extra),*);
    };
    (@munch $ty:ty, $inner:ident, [put_if_not_exists $(,$rest:ident)*], [$($acc:tt)*], $s:tt, $($extra:item),* $(,)?) => {
        delegate_remote_store!(@munch $ty, $inner, [$($rest),*], [
            $($acc)*
            async fn put_if_not_exists(
                &self,
                path: &str,
                data: Vec<u8>,
            ) -> Result<bool, RemoteError> {
                self.$inner.put_if_not_exists(path, data).await
            }
        ], $s, $($extra),*);
    };
    (@munch $ty:ty, $inner:ident, [get $(,$rest:ident)*], [$($acc:tt)*], $s:tt, $($extra:item),* $(,)?) => {
        delegate_remote_store!(@munch $ty, $inner, [$($rest),*], [
            $($acc)*
            async fn get(&self, path: &str) -> Result<Vec<u8>, RemoteError> {
                self.$inner.get(path).await
            }
        ], $s, $($extra),*);
    };
    (@munch $ty:ty, $inner:ident, [get_range $(,$rest:ident)*], [$($acc:tt)*], $s:tt, $($extra:item),* $(,)?) => {
        delegate_remote_store!(@munch $ty, $inner, [$($rest),*], [
            $($acc)*
            async fn get_range(
                &self,
                path: &str,
                range: std::ops::Range<u64>,
            ) -> Result<Vec<u8>, RemoteError> {
                self.$inner.get_range(path, range).await
            }
        ], $s, $($extra),*);
    };
    (@munch $ty:ty, $inner:ident, [exists $(,$rest:ident)*], [$($acc:tt)*], $s:tt, $($extra:item),* $(,)?) => {
        delegate_remote_store!(@munch $ty, $inner, [$($rest),*], [
            $($acc)*
            async fn exists(&self, path: &str) -> Result<bool, RemoteError> {
                self.$inner.exists(path).await
            }
        ], $s, $($extra),*);
    };
    (@munch $ty:ty, $inner:ident, [list $(,$rest:ident)*], [$($acc:tt)*], $s:tt, $($extra:item),* $(,)?) => {
        delegate_remote_store!(@munch $ty, $inner, [$($rest),*], [
            $($acc)*
            async fn list(&self, prefix: &str) -> Result<Vec<String>, RemoteError> {
                self.$inner.list(prefix).await
            }
        ], $s, $($extra),*);
    };
    (@munch $ty:ty, $inner:ident, [delete $(,$rest:ident)*], [$($acc:tt)*], $s:tt, $($extra:item),* $(,)?) => {
        delegate_remote_store!(@munch $ty, $inner, [$($rest),*], [
            $($acc)*
            async fn delete(&self, path: &str) -> Result<(), RemoteError> {
                self.$inner.delete(path).await
            }
        ], $s, $($extra),*);
    };
    (@munch $ty:ty, $inner:ident, [], [$($acc:tt)*], seen, $($extra:item),* $(,)?) => {
        #[async_trait::async_trait]
        impl RemoteStore for $ty {
            $($acc)*
            $($extra)*
        }
    };
    (@munch $ty:ty, $inner:ident, [], [$($acc:tt)*], unseen, $($extra:item),* $(,)?) => {
        #[async_trait::async_trait]
        impl RemoteStore for $ty {
            fn profile(&self) -> BackendProfile {
                self.$inner.profile()
            }
            $($acc)*
            $($extra)*
        }
    };
}

pub(crate) use delegate_remote_store;
