-- Demo only. Run on an empty, throwaway database.
create role authenticated;
create table notes (id int primary key, body text);
create table profiles (id int primary key, name text);
alter table notes enable row level security;
alter table profiles enable row level security;
grant select, insert, update, delete on notes, profiles to authenticated;
create policy add_notes on notes for insert to authenticated with check (true);
create policy read_profiles on profiles for select to authenticated using (true);
create policy add_profiles on profiles for insert to authenticated with check (true);
