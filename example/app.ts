await supabase.from('notes').insert({ id: 1, body: 'hi' })          // works
await supabase.from('notes').insert({ id: 2, body: 'yo' }).select() // 42501
await supabase.from('profiles').upsert({ id: 1, name: 'A' })        // 42501 on duplicates
await supabase.from('profiles').delete().eq('id', 1)                // silently does nothing
