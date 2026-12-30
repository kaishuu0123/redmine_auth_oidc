# frozen_string_literal: true

class CreateRedmineAuthOidcIdentities < ActiveRecord::Migration[7.2]
  def change
    create_table :redmine_auth_oidc_identities do |t|
      t.integer :user_id, null: false
      t.string :issuer, null: false
      t.string :subject, null: false
      # SHA-256 of (issuer, subject). Keeps the unique index case sensitive
      # and short on every database (MySQL collations ignore case).
      t.string :identity_digest, null: false, limit: 64
      t.string :linked_via, null: false, limit: 20
      t.datetime :last_login_at
      t.datetime :created_on, null: false
    end
    add_index :redmine_auth_oidc_identities, :identity_digest, unique: true
    add_index :redmine_auth_oidc_identities, [:user_id, :issuer], unique: true
  end
end
