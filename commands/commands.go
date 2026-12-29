// Package commands defines custom console commands for the admin API.
package commands

import laravel "go.laravel.com"

// All lists the application's custom console commands.
var All = []laravel.Command{
	&ChangeOperatorPassword{},
	&CreateOperator{},
	&DisableOperator{},
	&ImportSigner{},
	&RecoverSigner{},
}
