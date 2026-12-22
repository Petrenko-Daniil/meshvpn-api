package commands

import laravel "go.laravel.com"

// All lists the application's custom console commands.
var All = []laravel.Command{
	&CreateOperator{},
	&ImportSigner{},
}
