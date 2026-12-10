//! A user directory: Postgres via Repository<T>, Redis, OIDC with roles,
//! audit logging and OpenAPI. Run it with `cargo phurax dev`.

use phurax::prelude::*;
use phurax::redis::AsyncCommands;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// `Classified` writes `Debug`: names and emails print as `[personal]`.
#[derive(Entity, Classified, Serialize, JsonSchema, Clone)]
#[entity(table = "users")]
#[data(purpose = "user directory", retention = "2y")]
pub struct User {
    #[data(subject)]
    pub id: Uuid,
    #[data(personal)]
    pub name: String,
    #[data(personal)]
    pub email: String,
}

#[derive(Deserialize, JsonSchema, Classified)]
#[data(purpose = "user directory")]
pub struct NewUser {
    #[data(personal)]
    pub name: String,
    #[data(personal)]
    pub email: String,
}

#[derive(Serialize, JsonSchema)]
pub struct Stats {
    pub users: i64,
    pub lookups: i64,
}

#[service]
pub struct UserService {
    #[inject]
    users: Repository<User>,
    #[inject]
    redis: Redis,
}

#[controller("/api/users")]
impl UserService {
    /// Lists all users.
    #[get("/")]
    #[authenticated]
    async fn list(&self) -> Result<Vec<User>> {
        self.users.list_all().await
    }

    /// The caller, as seen by the server.
    #[get("/me")]
    #[authenticated]
    async fn me(&self, principal: Principal) -> Result<Principal> {
        Ok(principal)
    }

    /// Counts users and lookups.
    #[get("/stats")]
    #[roles_allowed("admin")]
    async fn stats(&self) -> Result<Stats> {
        let lookups: Option<i64> = self.redis.connection().get("users:lookups").await?;
        Ok(Stats {
            users: self.users.count().await?,
            lookups: lookups.unwrap_or(0),
        })
    }

    /// Loads one user.
    #[get("/{id}")]
    #[authenticated]
    async fn find(&self, id: Uuid) -> Result<User> {
        let _: i64 = self.redis.connection().incr("users:lookups", 1).await?;
        self.users.get(&id).await
    }

    /// Creates a user.
    #[post("/")]
    #[roles_allowed("admin")]
    #[audited]
    async fn create(&self, Json(new): Json<NewUser>) -> Result<Created<User>> {
        if new.name.trim().is_empty() || !new.email.contains('@') {
            return Err(Error::bad_request("name and a valid email are required"));
        }
        let user = User {
            id: Uuid::new_v4(),
            name: new.name,
            email: new.email,
        };
        Ok(Created(self.users.persist(&user).await?))
    }

    /// Deletes a user.
    #[delete("/{id}")]
    #[roles_allowed("admin")]
    #[audited]
    async fn delete(&self, id: Uuid) -> Result<()> {
        if self.users.delete_by_id(&id).await? {
            Ok(())
        } else {
            Err(Error::not_found("User not found"))
        }
    }
}

#[application]
async fn main() {
    Phurax::run().await;
}
