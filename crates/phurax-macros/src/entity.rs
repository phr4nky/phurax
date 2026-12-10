use proc_macro2::TokenStream;
use quote::quote;
use syn::spanned::Spanned;
use syn::{Data, DeriveInput, Fields, LitStr, Meta};

fn snake_case(s: &str) -> String {
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if c.is_uppercase() {
            if i > 0 {
                out.push('_');
            }
            out.extend(c.to_lowercase());
        } else {
            out.push(c);
        }
    }
    out
}

pub fn expand(item: TokenStream) -> syn::Result<TokenStream> {
    let input: DeriveInput = syn::parse2(item)?;
    let ident = &input.ident;
    if !input.generics.params.is_empty() {
        return Err(syn::Error::new(
            input.generics.span(),
            "#[derive(Entity)] does not support generics",
        ));
    }
    let Data::Struct(data) = &input.data else {
        return Err(syn::Error::new(
            input.span(),
            "#[derive(Entity)] works on structs with named fields",
        ));
    };
    let Fields::Named(fields) = &data.fields else {
        return Err(syn::Error::new(
            input.span(),
            "#[derive(Entity)] works on structs with named fields",
        ));
    };

    let mut table = format!("{}s", snake_case(&ident.to_string()));
    for a in input.attrs.iter().filter(|a| a.path().is_ident("entity")) {
        a.parse_nested_meta(|meta| {
            if meta.path.is_ident("table") {
                table = meta.value()?.parse::<LitStr>()?.value();
                Ok(())
            } else {
                Err(meta.error("supported: #[entity(table = \"name\")]"))
            }
        })?;
    }
    if !table
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.')
    {
        return Err(syn::Error::new(
            input.span(),
            "table names may only contain letters, digits, `_` and `.`",
        ));
    }

    let mut id_field = None;
    for f in &fields.named {
        if f.attrs
            .iter()
            .any(|a| matches!(&a.meta, Meta::Path(p) if p.is_ident("id")))
        {
            if id_field.is_some() {
                return Err(syn::Error::new(
                    f.span(),
                    "only one #[id] field is supported",
                ));
            }
            id_field = Some(f);
        }
    }
    let id_field = match id_field {
        Some(f) => f,
        None => fields
            .named
            .iter()
            .find(|f| f.ident.as_ref().is_some_and(|i| i == "id"))
            .ok_or_else(|| {
                syn::Error::new(
                    input.span(),
                    "mark the primary key with #[id] (or name it `id`)",
                )
            })?,
    };
    let name = ident.to_string();
    let name = name.strip_prefix("r#").unwrap_or(&name).to_string();
    let id_ident = id_field.ident.as_ref().expect("named field");
    let id_ty = &id_field.ty;
    let id_col = id_ident.to_string();

    let mut tenant_field = None;
    for f in &fields.named {
        if f.attrs
            .iter()
            .any(|a| matches!(&a.meta, Meta::Path(p) if p.is_ident("tenant")))
        {
            if tenant_field.is_some() {
                return Err(syn::Error::new(
                    f.span(),
                    "only one #[tenant] field is supported",
                ));
            }
            if std::ptr::eq(f, id_field) {
                return Err(syn::Error::new(
                    f.span(),
                    "the primary key cannot be the tenant column",
                ));
            }
            tenant_field = f.ident.clone();
        }
    }
    let tenancy = match &tenant_field {
        Some(t) => {
            let col = t.to_string();
            quote! {
                const TENANT_COLUMN: ::core::option::Option<&'static str> = ::core::option::Option::Some(#col);
                fn tenant(&self) -> ::core::option::Option<&str> {
                    ::core::option::Option::Some(::core::convert::AsRef::<str>::as_ref(&self.#t))
                }
            }
        }
        None => quote!(),
    };
    let scope_impl = if tenant_field.is_some() {
        quote!(impl ::phurax::db::TenantScoped<::phurax::db::Backend> for #ident {})
    } else {
        quote!(impl ::phurax::db::Unscoped<::phurax::db::Backend> for #ident {})
    };

    let idents: Vec<_> = fields
        .named
        .iter()
        .map(|f| f.ident.clone().expect("named"))
        .collect();
    let cols: Vec<String> = idents
        .iter()
        .map(|i| i.to_string().trim_start_matches("r#").to_string())
        .collect();

    // Only paths below `::phurax::db`, so the same code works on every
    // database backend: `phurax::db` is the one the application enabled.
    Ok(quote! {
        impl ::phurax::db::Entity<::phurax::db::Backend> for #ident {
            type Id = #id_ty;
            const TABLE: &'static str = #table;
            const ID_COLUMN: &'static str = #id_col;
            const COLUMNS: &'static [&'static str] = &[#(#cols),*];

            fn id(&self) -> &Self::Id {
                &self.#id_ident
            }

            #tenancy

            fn bind_columns(&self, binder: &mut ::phurax::db::Binder) -> ::phurax::Result<()> {
                #(binder.bind(#cols, &self.#idents)?;)*
                ::std::result::Result::Ok(())
            }

            fn from_row(row: &::phurax::db::Row) -> ::phurax::Result<Self> {
                ::std::result::Result::Ok(Self {
                    #(#idents: ::phurax::db::column(row, #cols)?,)*
                })
            }
        }

        #scope_impl

        ::phurax::db::__entity!(#ident);

        // Where the data map finds the table of a classified type.
        ::phurax::__private::inventory::submit! {
            ::phurax::data::EntityTable {
                name: #name,
                module: ::core::module_path!(),
                table: #table,
            }
        }
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn snake() {
        assert_eq!(super::snake_case("UserAccount"), "user_account");
    }
}
