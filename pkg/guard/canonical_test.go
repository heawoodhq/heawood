package guard

import "testing"

func TestCanonicalJSON(t *testing.T) {
	v := map[string]any{
		"b": []any{true, false, nil, 1.0},
		"a": "€\n",
		"n": 1e21,
		"m": 1e-7,
	}
	got, err := CanonicalJSON(v)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"a":"€\n","b":[true,false,null,1],"m":1e-7,"n":1e+21}`
	if string(got) != want {
		t.Fatalf("CanonicalJSON = %s, want %s", got, want)
	}
}
